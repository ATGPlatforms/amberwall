// Command gennotices writes THIRD_PARTY_NOTICES.md: the licence texts of
// everything a distribution of Amberwall ships with (docs spec DL8). Run it
// as `make notices`, after `make web` (the Go module list needs the embedded
// UI to build). It uses only the standard library, like internal/engine/genoui
// and internal/render/gencacerts, and fails rather than silently skipping a
// dependency whose licence file it cannot find.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// licenceNames is the file names a module's or package's licence text is
// looked up by, in order, so the same dependency always yields the same text.
var licenceNames = []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "license", "COPYING", "COPYING.txt", "COPYRIGHT"}

// licenceFileIn returns the first licence file name in dir, or "" when there
// is none.
func licenceFileIn(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name()] = true
	}
	for _, n := range licenceNames {
		if names[n] {
			return n
		}
	}
	return ""
}

// dep is one third-party thing the notices name: a Go module, an npm package
// in the UI bundle, or a written entry. Text is the licence text verbatim when
// we ship one; note is the one-line licence name and where it comes from.
type dep struct {
	name string
	note string
	text string
}

// goModule is one Go module linked into amberwalld: its module path, its
// directory, and the directories of its linked packages that sit outside the
// module root (their licence files travel too — shoutrrr's pkg/color is the
// case in point).
type goModule struct {
	path, dir string
	pkgDirs   []string
}

// goModules lists the modules linked into amberwalld, with each module's
// directory, by asking go list for the packages behind the binary (with the
// UI embedded, as the release builds it). The standard library has no Module
// and is added by hand instead.
func goModules() ([]goModule, error) {
	cmd := exec.Command("go", "list", "-deps", "-json", "-tags", "withui", "./cmd/amberwalld")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	seen := map[string]string{}
	pkgDirs := map[string]map[string]bool{}
	dec := json.NewDecoder(&out)
	for {
		var p struct {
			Dir    string
			Module *struct {
				Path string
				Dir  string
			} `json:"Module"`
		}
		if err := dec.Decode(&p); err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}
		if p.Module == nil || p.Module.Path == "github.com/ATGPlatforms/amberwall" || p.Module.Dir == "" {
			continue
		}
		if _, dup := seen[p.Module.Path]; !dup {
			seen[p.Module.Path] = p.Module.Dir
			pkgDirs[p.Module.Path] = map[string]bool{}
		}
		if p.Dir != "" && p.Dir != p.Module.Dir {
			pkgDirs[p.Module.Path][p.Dir] = true
		}
	}
	var mods []goModule
	for path, dir := range seen {
		dirs := make([]string, 0, len(pkgDirs[path]))
		for d := range pkgDirs[path] {
			dirs = append(dirs, d)
		}
		sort.Strings(dirs)
		mods = append(mods, goModule{path: path, dir: dir, pkgDirs: dirs})
	}
	sort.Slice(mods, func(i, j int) bool { return mods[i].path < mods[j].path })
	return mods, nil
}

// npmPackages reads the package names the Vite plugin recorded in the build
// output (web/dist/third-party.json): the packages whose files went into the
// UI bundle.
func npmPackages(dist string) ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(dist, "third-party.json"))
	if err != nil {
		return nil, fmt.Errorf("reading %s/third-party.json (run `make web` first): %w", dist, err)
	}
	var names []string
	if err := json.Unmarshal(raw, &names); err != nil {
		return nil, err
	}
	return names, nil
}

// writtenNotices are the things no tool lists: named here, with their licence
// and where it comes from, and their text where we ship one.
func writtenNotices(web string) ([]dep, error) {
	goroot := os.Getenv("GOROOT")
	if goroot == "" {
		out, err := exec.Command("go", "env", "GOROOT").Output()
		if err != nil {
			return nil, err
		}
		goroot = strings.TrimSpace(string(out))
	}
	var goStd = dep{
		name: "The Go standard library (compiled into amberwalld)",
		note: "BSD-3-Clause — the Go licence, as published with the toolchain",
	}
	b, err := os.ReadFile(filepath.Join(goroot, "LICENSE"))
	if err != nil {
		return nil, fmt.Errorf("reading the Go licence (%s/LICENSE): %w", goroot, err)
	}
	goStd.text = string(b)
	figtree := dep{
		name: "The Figtree font (web/public/fonts/figtree.woff2)",
		note: "OFL-1.1 — the SIL Open Font License; the licence travels beside the font",
	}
	fb, err := os.ReadFile(filepath.Join(web, "public", "fonts", "figtree-OFL.txt"))
	if err != nil {
		return nil, fmt.Errorf("reading the Figtree licence (web/public/fonts/figtree-OFL.txt): %w", err)
	}
	figtree.text = string(fb)
	wb, err := os.ReadFile(filepath.Join(web, "node_modules", "workbox-core", "LICENSE"))
	if err != nil {
		return nil, fmt.Errorf("reading the Workbox licence (web/node_modules/workbox-core/LICENSE): %w", err)
	}
	return []dep{
		goStd,
		{
			name: "Workbox (in the service worker web/dist/sw.js)",
			note: "MIT — generated into the service worker by vite-plugin-pwa: https://github.com/GoogleChrome/workbox#mit-license",
			text: string(wb),
		},
		{
			name: "The Mozilla CA bundle (internal/render/cacerts/cacert.pem)",
			note: "MPL-2.0 — Mozilla's certificate list, in curl's PEM distribution; the file in this repository is the source: https://www.mozilla.org/en-US/MPL/2.0/",
		},
		{
			name: "The IEEE OUI table (internal/engine/oui.csv)",
			note: "The IEEE Registration Authority's public listing of organizationally unique identifiers: https://standards.ieee.org/products-programs/regauth/",
		},
		figtree,
	}, nil
}

// licenceLikePrefixes are the base-name prefixes of a licence-like file,
// matched without regard to case (F9): NOTICE files, COPYING variants and
// the extra licences some modules carry beside their primary one.
var licenceLikePrefixes = []string{"licence", "license", "copying", "copyright", "notice"}

// licenceLikeFiles lists dir's regular files whose base name starts with a
// licence-like prefix, in the sorted order os.ReadDir answers.
func licenceLikeFiles(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		base := e.Name()
		lower := strings.ToLower(base)
		for _, p := range licenceLikePrefixes {
			if strings.HasPrefix(lower, p) {
				names = append(names, base)
				break
			}
		}
	}
	return names
}

// collectDeps turns the module list and the package names into deps, reading
// each licence text from its directory and failing on the first one missing.
// Every licence-like file other than a module's or package's primary one
// becomes an extra entry of its own, named with its path under the module
// root (F9): NOTICE attributions, dual licences and package-level licences
// all travel with the distribution.
func collectDeps(mods []goModule, pkgs []string, web string) ([]dep, error) {
	var deps []dep
	for _, m := range mods {
		name := licenceFileIn(m.dir)
		if name == "" {
			return nil, fmt.Errorf("module %s has no licence file in %s", m.path, m.dir)
		}
		text, err := os.ReadFile(filepath.Join(m.dir, name))
		if err != nil {
			return nil, fmt.Errorf("reading %s's licence: %w", m.path, err)
		}
		note := "linked into amberwalld — licence file " + name
		deps = append(deps, dep{name: m.path, note: note, text: string(text)})
		seen := map[string]bool{name: true}
		for _, d := range append([]string{m.dir}, m.pkgDirs...) {
			for _, f := range licenceLikeFiles(d) {
				rel, err := filepath.Rel(m.dir, filepath.Join(d, f))
				if err != nil {
					return nil, err
				}
				slash := filepath.ToSlash(rel)
				if seen[slash] {
					continue
				}
				seen[slash] = true
				extra := dep{
					name: m.path + " — " + slash,
					note: strings.Replace(note, name, slash, 1),
				}
				b, err := os.ReadFile(filepath.Join(d, f))
				if err != nil {
					return nil, fmt.Errorf("reading %s's licence: %w", m.path, err)
				}
				extra.text = string(b)
				deps = append(deps, extra)
			}
		}
	}
	for _, p := range pkgs {
		dir := filepath.Join(web, "node_modules", p)
		name := licenceFileIn(dir)
		if name == "" {
			return nil, fmt.Errorf("npm package %s has no licence file in %s", p, dir)
		}
		text, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("reading %s's licence: %w", p, err)
		}
		note := "licence file " + name
		deps = append(deps, dep{name: p + " (in the UI bundle)", note: note, text: string(text)})
		for _, f := range licenceLikeFiles(dir) {
			if f == name {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, f))
			if err != nil {
				return nil, fmt.Errorf("reading %s's licence: %w", p, err)
			}
			deps = append(deps, dep{
				name: p + " (in the UI bundle) — " + f,
				note: strings.Replace(note, name, f, 1),
				text: string(b),
			})
		}
	}
	written, err := writtenNotices(web)
	if err != nil {
		return nil, err
	}
	return append(deps, written...), nil
}

// buildNotices assembles the file from the deps, sorted by name, with no
// version numbers anywhere: a routine version bump leaves the file alone, and
// a new dependency changes it.
func buildNotices(deps []dep) []byte {
	sort.Slice(deps, func(i, j int) bool { return deps[i].name < deps[j].name })
	var b bytes.Buffer
	fmt.Fprintln(&b, "# Third-party notices")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "This distribution of Amberwall ships with the following third-party")
	fmt.Fprintln(&b, "material. Each entry names its licence and carries its text where the")
	fmt.Fprintln(&b, "distribution includes one.")
	fmt.Fprintln(&b)
	for _, d := range deps {
		fmt.Fprintf(&b, "## %s\n\n", d.name)
		fmt.Fprintf(&b, "%s\n", d.note)
		if d.text != "" {
			fmt.Fprintln(&b)
			text := strings.TrimRight(d.text, "\n")
			for _, line := range strings.Split(text, "\n") {
				if line == "" {
					fmt.Fprintln(&b)
					continue
				}
				fmt.Fprintf(&b, "    %s\n", line)
			}
		}
		fmt.Fprintln(&b)
	}
	return b.Bytes()
}

func main() {
	root, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	mods, err := goModules()
	if err != nil {
		fmt.Fprintln(os.Stderr, "gennotices:", err)
		os.Exit(1)
	}
	if len(mods) < 5 {
		fmt.Fprintln(os.Stderr, "gennotices: go listed only", len(mods), "modules; refusing to write a nearly-empty notices file")
		os.Exit(1)
	}
	pkgs, err := npmPackages(filepath.Join(root, "web", "dist"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "gennotices:", err)
		os.Exit(1)
	}
	if len(pkgs) < 3 {
		fmt.Fprintln(os.Stderr, "gennotices: the bundle lists only", len(pkgs), "packages; refusing to write a nearly-empty notices file")
		os.Exit(1)
	}
	deps, err := collectDeps(mods, pkgs, filepath.Join(root, "web"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "gennotices:", err)
		os.Exit(1)
	}
	out := buildNotices(deps)
	if err := os.WriteFile(filepath.Join(root, "THIRD_PARTY_NOTICES.md"), out, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "gennotices:", err)
		os.Exit(1)
	}
	fmt.Printf("THIRD_PARTY_NOTICES.md: %d entries, %d lines\n", len(deps), bytes.Count(out, []byte("\n")))
}
