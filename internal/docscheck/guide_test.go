package docscheck

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The optional backslash before each quote is Go string escaping: a Go
// source writes the phrase as `the guide's \"…\"`, the web as plain
// quotes, and the citation is the same words in both.
var guidesCitation = regexp.MustCompile(`(?i)the guide's \\?"([^"]+?)\\?"`)
var markdownLink = regexp.MustCompile(`\[[^\]]*\]\(([^)\s]+)(?: "[^"]*")?\)`)
var boldLabel = regexp.MustCompile(`\*\*([^*]+)\*\*`)

// walkSources walks one tree's source files (code, not documents: the
// no-walk rule is about the public docs), skipping tests and build output.
func walkSources(t *testing.T, tree string, suffixes ...string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(filepath.Join(root, tree), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "node_modules" || d.Name() == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		for _, s := range suffixes {
			if strings.HasSuffix(p, s) && !strings.HasSuffix(p, "_test.go") &&
				!strings.HasSuffix(p, ".test.ts") && !strings.HasSuffix(p, ".test.tsx") {
				out = append(out, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// guideHeadings is the guide's H2 and H3 heading text, whitespace-collapsed.
func guideHeadings(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, d := range PublicDocs() {
		if d.Path != "docs/guide.md" {
			continue
		}
		for _, line := range strings.Split(d.Text, "\n") {
			if strings.HasPrefix(line, "## ") || strings.HasPrefix(line, "### ") {
				out[CollapseSpaces(strings.TrimLeft(line, "# "))] = true
			}
		}
	}
	if len(out) < 15 {
		t.Fatalf("the guide has only %d H2/H3 headings; too few to be the guide", len(out))
	}
	return out
}

// TestTheSourceCitesRealGuideTitles is check 2: every `the guide's "…"`
// phrase in non-test Go and non-test web/src TypeScript names an H2 or H3 of
// the guide exactly. The source's copies are prose a household reads when
// something has gone wrong; a renamed section that the screens still cite
// sends them hunting for a heading that is not there. Whitespace is
// collapsed first, because JSX breaks the phrase across lines.
func TestTheSourceCitesRealGuideTitles(t *testing.T) {
	headings := guideHeadings(t)
	cited := 0
	files := walkSources(t, "cmd", ".go")
	files = append(files, walkSources(t, "internal", ".go")...)
	files = append(files, walkSources(t, "web/src", ".ts", ".tsx")...)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range guidesCitation.FindAllStringSubmatch(CollapseSpaces(string(b)), -1) {
			cited++
			if !headings[m[1]] {
				t.Errorf("%s cites the guide's %q, which is not a guide heading", f, m[1])
			}
		}
	}
	if cited < 2 {
		t.Fatalf("the source cites %d guide titles; too few to be the citations (2 at this state)", cited)
	}
}

// TestDocLinksAndAnchorsResolve is check 4: every relative link and image in
// the public docs resolves to a file in the repo, and every #anchor matches
// a heading in its target by GitHub's slug rule. External https:// links are
// not followed (spec §1).
func TestDocLinksAndAnchorsResolve(t *testing.T) {
	links := 0
	for _, d := range PublicDocs() {
		own := headingSlugs(d.Text)
		for _, m := range markdownLink.FindAllStringSubmatch(d.Text, -1) {
			target := m[1]
			if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			links++
			linkPath, anchor, _ := strings.Cut(strings.TrimSuffix(target, "/"), "#")
			if linkPath == "" {
				if !own[anchor] {
					t.Errorf("%s links to #%s, which is no heading of its own", d.Path, anchor)
				}
				continue
			}
			resolved := filepath.Join(root, filepath.FromSlash(path.Join(path.Dir(d.Path), linkPath)))
			b, err := os.ReadFile(resolved)
			if err != nil {
				t.Errorf("%s links to %s, which does not exist", d.Path, target)
				continue
			}
			if anchor != "" && strings.HasSuffix(linkPath, ".md") {
				if !headingSlugs(string(b))[anchor] {
					t.Errorf("%s links to %s, but %s has no heading that slugs to %s", d.Path, target, linkPath, anchor)
				}
			}
		}
	}
	if links < 105 {
		t.Fatalf("checked only %d relative links across the public docs; too few to be the documentation (105 at this state)", links)
	}
}

// headingSlugs is every heading of a document under GitHub's slug rule,
// repeats included.
func headingSlugs(text string) map[string]bool {
	seen := map[string]int{}
	out := map[string]bool{}
	for _, h := range Headings(text) {
		out[GitHubSlug(h, seen)] = true
	}
	return out
}

// TestNoOrphanImages is check 5: every file in docs/images is referenced by
// a public document, so the directory cannot collect pictures nothing shows.
func TestNoOrphanImages(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join(root, "docs", "images"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		referenced := false
		for _, d := range PublicDocs() {
			if strings.Contains(d.Text, "images/"+name) {
				referenced = true
				break
			}
		}
		if !referenced {
			t.Errorf("docs/images/%s is referenced by no public document", name)
		}
	}
	if len(entries) < 6 {
		t.Fatalf("docs/images holds only %d files; too few to be the walkthrough's six (6 at this state)", len(entries))
	}
}

// foldApostrophes: curly and straight apostrophes count as the same
// character (spec §4, check 7).
func foldApostrophes(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "’", "'"), "‘", "'")
}

// TestWalkthroughLabelsExistInTheSource is check 7 (⚑1): every bold label in
// the guide's Taking over your router section appears verbatim — apostrophe
// folds aside — in a non-test .tsx file under web/src. A label a screen
// never shows would teach the household words the product does not use.
func TestWalkthroughLabelsExistInTheSource(t *testing.T) {
	var section string
	for _, d := range PublicDocs() {
		if d.Path != "docs/guide.md" {
			continue
		}
		var ok bool
		if section, ok = Section(d.Text, "Taking over your router"); !ok {
			t.Fatal("docs/guide.md has no \"## Taking over your router\" section")
		}
	}
	var sources []string
	for _, f := range walkSources(t, "web/src", ".tsx") {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, foldApostrophes(string(b)))
	}
	labels := 0
	for _, m := range boldLabel.FindAllStringSubmatch(section, -1) {
		labels++
		want := foldApostrophes(CollapseSpaces(m[1]))
		found := false
		for _, src := range sources {
			if strings.Contains(src, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("the walkthrough's label %q is in no non-test .tsx under web/src", want)
		}
	}
	if labels < 78 {
		t.Fatalf("checked only %d bold labels in the walkthrough; too few to be the section (78 at this state)", labels)
	}
}

// TestFoldApostrophes pins check 7's normalisation: curly and straight
// apostrophes count as the same character, so a guide written with a word
// processor's quotes still matches the source's straight ones.
func TestFoldApostrophes(t *testing.T) {
	if got := foldApostrophes("I’ll ‘x’"); got != "I'll 'x'" {
		t.Errorf("foldApostrophes = %q", got)
	}
}
