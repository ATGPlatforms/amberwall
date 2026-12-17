package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// fixtureModule makes a directory that looks like a module's home, with the
// files it is given.
func fixtureModule(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// fixtureWeb makes a web/ tree holding node_modules packages and the font's
// licence, so collectDeps and writtenNotices can run against it.
func fixtureWeb(t *testing.T, packages map[string]string) string {
	t.Helper()
	web := t.TempDir()
	for name, body := range packages {
		dir := filepath.Join(web, "node_modules", name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fonts := filepath.Join(web, "public", "fonts")
	if err := os.MkdirAll(fonts, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fonts, "figtree-OFL.txt"), []byte("SIL Open Font License 1.1\n(figtree)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return web
}

// TestCollectFailsOnAMissingLicenceFile (docs spec DL8): a linked module with
// no licence file is a spec question, never a silent skip.
func TestCollectFailsOnAMissingLicenceFile(t *testing.T) {
	with := fixtureModule(t, map[string]string{"LICENSE": "BSD"})
	without := fixtureModule(t, map[string]string{"src.go": "package x"})
	web := fixtureWeb(t, map[string]string{"react": "MIT"})
	_, err := collectDeps([]goModule{{path: "example.com/with", dir: with}, {path: "example.com/without", dir: without}}, []string{"react"}, web)
	if err == nil || !strings.Contains(err.Error(), "example.com/without has no licence file") {
		t.Fatalf("err = %v, want the missing licence refusal", err)
	}
}

// TestCollectFailsOnAMissingNPMLicenceFile: the same rule on the web side.
func TestCollectFailsOnAMissingNPMLicenceFile(t *testing.T) {
	mod := fixtureModule(t, map[string]string{"LICENSE": "BSD"})
	web := fixtureWeb(t, map[string]string{"react": "MIT"})
	if err := os.MkdirAll(filepath.Join(web, "node_modules", "qrcode"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := collectDeps([]goModule{{path: "example.com/with", dir: mod}}, []string{"react", "qrcode"}, web)
	if err == nil || !strings.Contains(err.Error(), "npm package qrcode has no licence file") {
		t.Fatalf("err = %v, want the missing licence refusal", err)
	}
}

// TestLicenceFileInPrefersThePlainName: the order is fixed, so the same
// dependency always yields the same text.
func TestLicenceFileInPrefersThePlainName(t *testing.T) {
	dir := fixtureModule(t, map[string]string{"LICENSE.md": "md", "COPYING": "copying"})
	if got := licenceFileIn(dir); got != "LICENSE.md" {
		t.Fatalf("licenceFileIn = %q, want LICENSE.md (the earliest name present)", got)
	}
	dir = fixtureModule(t, map[string]string{"COPYING": "copying", "COPYRIGHT": "c"})
	if got := licenceFileIn(dir); got != "COPYING" {
		t.Fatalf("licenceFileIn = %q, want COPYING", got)
	}
}

// TestBuildNoticesSortsAndCarriesTheText: the output is sorted by name,
// carries each licence's text verbatim, and never writes a version number —
// a routine version bump leaves the file alone (docs spec DL8).
func TestBuildNoticesSortsAndCarriesTheText(t *testing.T) {
	out := string(buildNotices([]dep{
		{name: "z.example.com/last", note: "note z"},
		{name: "a.example.com/first", note: "note a", text: "line one\n\nline two\n"},
	}))
	first := strings.Index(out, "a.example.com/first")
	last := strings.Index(out, "z.example.com/last")
	if first < 0 || last < 0 || first > last {
		t.Fatalf("entries not sorted by name:\n%s", out)
	}
	if !strings.Contains(out, "    line one\n\n    line two\n") {
		t.Fatalf("the licence text is not carried verbatim, indented:\n%s", out)
	}
	headingVersion := regexp.MustCompile(`(?m)^## .*(@[0-9]| v[0-9]+\.[0-9])`)
	if m := headingVersion.FindString(out); m != "" {
		t.Fatalf("an entry heading carries a version: %q", m)
	}
}

// TestBuildNoticesWritesTheFloor: the file always says what it is, whatever
// the dep list holds.
func TestBuildNoticesWritesTheFloor(t *testing.T) {
	out := string(buildNotices(nil))
	if !strings.HasPrefix(out, "# Third-party notices\n") {
		t.Fatalf("the file does not open with its title:\n%s", out)
	}
	if !strings.Contains(out, "ships with the following third-party") {
		t.Fatalf("the preamble is gone:\n%s", out)
	}
}

// TestWrittenNoticesNameTheFiveWrittenEntries: the Go standard library,
// Workbox, the CA bundle, the OUI table and the Figtree font are all named,
// and the font's licence text is carried from where it ships (docs spec DL8,
// ⚑9). The floor keeps the walk from passing by listing nothing.
func TestWrittenNoticesNameTheFiveWrittenEntries(t *testing.T) {
	goroot := t.TempDir()
	if err := os.WriteFile(filepath.Join(goroot, "LICENSE"), []byte("The Go licence\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOROOT", goroot)
	web := fixtureWeb(t, map[string]string{"workbox-core": "MIT — Copyright Google LLC\n"})
	entries, err := writtenNotices(web)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) < 5 {
		t.Fatalf("only %d written entries", len(entries))
	}
	joined := ""
	for _, e := range entries {
		joined += e.name + "\n" + e.note + "\n"
	}
	for _, want := range []string{"Go standard library", "Workbox", "Mozilla CA bundle", "IEEE OUI table", "Figtree"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the written entries do not name %q", want)
		}
	}
	out := string(buildNotices(entries))
	if !strings.Contains(out, "SIL Open Font License 1.1") {
		t.Error("the Figtree licence text is not carried")
	}
}
