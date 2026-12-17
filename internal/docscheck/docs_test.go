package docscheck

import (
	"strings"
	"testing"
)

// TestPublicDocsIsTheExplicitList pins §4's public set and its shape: the
// four root documents and the top level of docs/ — and nothing else, however
// much more the checkout holds (the untracked CLAUDE.md and the private
// trees under docs/ are what a walk would wrongly read). A listed document
// that stops existing panics the read (PublicDocs), and every path must
// have the list's shape, so a stray file cannot slip in.
func TestPublicDocsIsTheExplicitList(t *testing.T) {
	docs := PublicDocs()
	if len(docs) < 6 {
		t.Fatalf("PublicDocs returned %d documents, want at least the four roots and the two guides", len(docs))
	}
	// The list's shape, not a deny-list of names: each document is one of
	// the four roots or a top-level docs/*.md. Anything else — CLAUDE.md,
	// docs/sub/…, .github templates — is out, whatever it is called.
	for _, d := range docs {
		root := d.Path == "README.md" || d.Path == "CHANGELOG.md" ||
			d.Path == "CONTRIBUTING.md" || d.Path == "SECURITY.md"
		if !root && (!strings.HasPrefix(d.Path, "docs/") || !strings.HasSuffix(d.Path, ".md")) {
			t.Errorf("%s is not a public document", d.Path)
		}
		if !root && strings.Contains(strings.TrimPrefix(d.Path, "docs/"), "/") {
			t.Errorf("%s is not top-level docs/", d.Path)
		}
		if d.Text == "" {
			t.Errorf("%s is empty", d.Path)
		}
	}
	seen := map[string]bool{}
	for _, d := range docs {
		seen[d.Path] = true
	}
	for _, want := range []string{"README.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md", "docs/guide.md", "docs/configuration.md"} {
		if !seen[want] {
			t.Errorf("%s missing from the public list", want)
		}
	}
}

// TestCodeSpansAndFencedLines pins the extractors on a small document that
// has one of each: a code span, a fence, a heading with a span, and a fence
// inside a list item (indented fences count too).
func TestCodeSpansAndFencedLines(t *testing.T) {
	doc := "# Title with `one`\n\ntext `two` and `three` here\n\n~~~sh\nfenced `not-a-span`\nsecond line\n~~~\n"
	spans := CodeSpans(doc)
	if strings.Join(spans, "|") != "one|two|three" {
		t.Errorf("spans = %v, want one|two|three", spans)
	}
	fenced := FencedLines(doc)
	if len(fenced) != 2 || fenced[0] != "fenced `not-a-span`" || fenced[1] != "second line" {
		t.Errorf("fenced = %q, want the two lines inside the fence", fenced)
	}
	if h := Headings(doc); len(h) != 1 || h[0] != "Title with `one`" {
		t.Errorf("headings = %q, want the one heading", h)
	}
	// ATX rules the checkers rely on: a fence's content is not headings, a
	// # needs its space, and a closing # run — only after a space, as
	// CommonMark has it — is not part of the text.
	docs2 := "# Real\n\n```sh\n# comment in a fence\n```\n\n#NoSpace\n\n## Closed ##\n\n## C#\n"
	h := Headings(docs2)
	if len(h) != 3 || h[0] != "Real" || h[1] != "Closed" || h[2] != "C#" {
		t.Errorf("headings = %q, want Real, Closed and C# only", h)
	}
}

// TestGitHubSlug pins GitHub's anchor rule on the shapes that break a merely
// lowercase-and-dash slugger: capitals, punctuation (dropped), spaces,
// underscores kept, and a repeated heading's -1 (Review Focus 5).
func TestGitHubSlug(t *testing.T) {
	seen := map[string]int{}
	cases := []struct{ heading, want string }{
		{"AW_BIND_ADDR", "aw_bind_addr"},
		{"What you need", "what-you-need"},
		{"Routers and versions", "routers-and-versions"},
		{"Going back to an older version", "going-back-to-an-older-version"},
		{"Ports (on this computer)", "ports-on-this-computer"},
		{"A.B/C — D'E", "abc--de"},
		{"What you need", "what-you-need-1"},
		{"What you need", "what-you-need-2"},
	}
	for _, tc := range cases {
		if got := GitHubSlug(tc.heading, seen); got != tc.want {
			t.Errorf("GitHubSlug(%q) = %q, want %q", tc.heading, got, tc.want)
		}
	}
}

// TestCollapseSpaces pins the whitespace collapse check 2 normalises with.
func TestCollapseSpaces(t *testing.T) {
	if got := CollapseSpaces("  the guide's \"Backing up\n\tand restoring\" "); got != `the guide's "Backing up and restoring"` {
		t.Errorf("CollapseSpaces = %q", got)
	}
}

// TestPublicDocsListsEachDocumentOnce pins PublicDocs' known set: the list
// names docs/guide.md and docs/configuration.md, so the directory read must
// skip them. Read twice, their commands would count twice toward the
// command check's floor.
func TestPublicDocsListsEachDocumentOnce(t *testing.T) {
	seen := map[string]bool{}
	for _, d := range PublicDocs() {
		if seen[d.Path] {
			t.Errorf("%s is listed twice", d.Path)
		}
		seen[d.Path] = true
	}
}

// TestFencesHideTheirContent pins both fence styles in each extractor: a
// line inside ``` or ~~~ is fenced content, never a code span and never a
// heading, whichever fence holds it.
func TestFencesHideTheirContent(t *testing.T) {
	for _, fence := range []string{"```", "~~~"} {
		doc := fence + "sh\n# not `a` heading\n" + fence + "\n"
		if s := CodeSpans(doc); len(s) != 0 {
			t.Errorf("%s fence: spans = %q, want none", fence, s)
		}
		if f := FencedLines(doc); len(f) != 1 || f[0] != "# not `a` heading" {
			t.Errorf("%s fence: fenced = %q, want the one line", fence, f)
		}
		if h := Headings(doc); len(h) != 0 {
			t.Errorf("%s fence: headings = %q, want none", fence, h)
		}
	}
}

// TestHeadingsSkipsWhatIsNotAHeading pins the rest of Headings' ATX rules: a
// line with no leading # is not a heading, even indented; seven #'s make a
// paragraph; and a closing run is #'s alone, so "Use C#" keeps its last word.
func TestHeadingsSkipsWhatIsNotAHeading(t *testing.T) {
	doc := " indented text\n\n####### Seven\n\n## Use C#\n"
	if h := Headings(doc); len(h) != 1 || h[0] != "Use C#" {
		t.Errorf("headings = %q, want Use C# only", h)
	}
}

func TestSection(t *testing.T) {
	for _, tc := range []struct {
		name, text, heading, want string
		ok                        bool
	}{
		{"a fenced H2 is not a heading", "## A\none\n```\n## B\n```\ntwo\n## C\nthree", "A", "one\n```\n## B\n```\ntwo", true},
		{"an H3 neither matches nor ends a section", "### A\nx\n## A\none\n### B\ntwo\n## C", "A", "one\n### B\ntwo", true},
		{"the last section runs to the end", "## A\none\n## B\ntwo\n", "B", "two\n", true},
		{"a missing heading", "## A\none", "B", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := Section(tc.text, tc.heading)
			if got != tc.want || ok != tc.ok {
				t.Errorf("Section(%q, %q) = %q, %v; want %q, %v", tc.text, tc.heading, got, ok, tc.want, tc.ok)
			}
		})
	}
}
