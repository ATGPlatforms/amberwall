// Package docscheck reads the public documentation the way the doc-truth
// checks (docs spec §4) read it: an explicit list of files, never a walk of
// the tree — a local checkout also holds the untracked CLAUDE.md and the
// private trees under docs/, and a walk would read them and answer
// differently there than in CI.
package docscheck

import (
	"os"
	"path/filepath"
	"strings"
)

// Doc is one public document: its repo-relative path and its text.
type Doc struct {
	Path string
	Text string
}

// root is the repository root as seen from this package.
var root = filepath.Join("..", "..")

// PublicDocs is §4's explicit list: the four root documents and the top
// level of docs/. It is a list on purpose (see the package comment), and the
// count is pinned by TestPublicDocsIsTheExplicitList.
func PublicDocs() []Doc {
	names := []string{
		"README.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md",
		"docs/guide.md", "docs/configuration.md",
	}
	// docs/*.md is small and public by rule; read the directory for its
	// top-level markdown only — never a recursive walk.
	entries, err := os.ReadDir(filepath.Join(root, "docs"))
	if err != nil {
		panic("docscheck: cannot read docs/: " + err.Error())
	}
	known := map[string]bool{"docs/guide.md": true, "docs/configuration.md": true}
	for _, e := range entries {
		name := "docs/" + e.Name()
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".md") && !known[name] {
			names = append(names, name)
		}
	}
	out := make([]Doc, 0, len(names))
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(n)))
		if err != nil {
			panic("docscheck: cannot read " + n + ": " + err.Error())
		}
		out = append(out, Doc{Path: n, Text: string(b)})
	}
	return out
}

// CodeSpans returns the text of every `code span` in a markdown document,
// with the spans' backticks stripped. Headings, prose and tables all count;
// fenced blocks do not (FencedLines covers those).
func CodeSpans(text string) []string {
	var out []string
	in := false
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			in = !in
			continue
		}
		if in {
			continue
		}
		parts := strings.Split(line, "`")
		for i := 1; i+1 < len(parts); i += 2 {
			if parts[i] != "" {
				out = append(out, parts[i])
			}
		}
	}
	return out
}

// FencedLines returns the lines inside every fenced block (``` or ~~~),
// excluding the fences themselves.
func FencedLines(text string) []string {
	var out []string
	in := false
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			in = !in
			continue
		}
		if in {
			out = append(out, line)
		}
	}
	return out
}

// Headings returns every markdown heading's text (## and deeper included),
// with the leading #'s stripped. ATX only: the # needs its space, a closing
// run of #'s is not part of the text, and lines inside a fence are content,
// not headings.
func Headings(text string) []string {
	var out []string
	in := false
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			in = !in
			continue
		}
		if in {
			continue
		}
		var hashes, rest int
		for rest < len(line) && line[rest] == '#' {
			hashes++
			rest++
		}
		if hashes == 0 || hashes > 6 || rest >= len(line) || line[rest] != ' ' {
			continue
		}
		words := strings.TrimSpace(line[rest:])
		// CommonMark: a closing run of #'s counts only after a space, so
		// "Closed ##" closes but "C#" keeps its hash.
		if strings.HasSuffix(words, "#") {
			if i := strings.LastIndexByte(words, ' '); i >= 0 && strings.TrimRight(words[i+1:], "#") == "" {
				words = strings.TrimSpace(words[:i])
			}
		}
		if words = strings.TrimSpace(words); words != "" {
			out = append(out, words)
		}
	}
	return out
}

// Section is the body of the H2 whose words are exactly heading: the lines
// after the line "## <heading>", up to the next H2 or the end of the text.
// Fenced lines are never headings (Headings' fence rule), and an H3 or deeper
// neither matches nor ends a section. ok is false when there is no such H2.
func Section(text, heading string) (body string, ok bool) {
	lines := strings.Split(text, "\n")
	in := false
	start := -1
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			in = !in
			continue
		}
		if in || !strings.HasPrefix(line, "## ") {
			continue
		}
		if start >= 0 {
			return strings.Join(lines[start:i], "\n"), true
		}
		if strings.TrimSpace(line[len("## "):]) == heading {
			start = i + 1
		}
	}
	if start < 0 {
		return "", false
	}
	return strings.Join(lines[start:], "\n"), true
}

// GitHubSlug is GitHub's anchor rule over the letters these documents use:
// lowercase; drop everything except ASCII letters, digits, spaces, hyphens
// and underscores; spaces become hyphens; a repeat gets -1, -2 after it.
// The rule is deliberately ASCII-only and does not re-bump a suffix that
// collides with an existing slug (GitHub's own slugger does both): a
// heading outside that — accented letters, a second "A" after "A-1" —
// slugs differently here and shows up as a broken link, which is a loud
// failure rather than a silent one.
func GitHubSlug(heading string, seen map[string]int) string {
	var b strings.Builder
	for _, r := range strings.ToLower(heading) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == ' ':
			b.WriteRune(r)
		}
	}
	slug := strings.ReplaceAll(b.String(), " ", "-")
	seen[slug]++
	if n := seen[slug]; n > 1 {
		slug = slug + "-" + itoa(n-1)
	}
	return slug
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for ; n > 0; n /= 10 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
	}
	return string(digits)
}

// CollapseSpaces squeezes every run of whitespace to one space and trims the
// ends — the normalisation check 2 needs, because JSX breaks a phrase across
// lines at a string literal's own line break.
func CollapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
