package main

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/docscheck"
)

// amberwalldCommand finds `amberwalld <command>` and `amberwalld router
// <sub>` inside one code span or fenced line, and the guide's compose form
// `docker compose run [--flags] amberwall <command>` too — through the
// image's ENTRYPOINT that form runs the same binary (docs spec §4, check 3).
// Only router's subcommands are checked after the command word: that is the
// one command whose subcommands the documents show in a checkable form —
// `amberwalld spike conntrack`, say, validates as the spike command alone.
var amberwalldCommand = regexp.MustCompile(`(?:\bamberwalld|\bdocker compose run(?:\s+-{1,2}[a-zA-Z-]+)*\s+amberwall)\s+(?:router\s+([a-z]+)|([a-z]+))\b`)

// TestDocsNameRealCommands is check 3: every amberwalld command the public
// docs show exists in the CLI — the commands table and router's own table,
// both in this package, which is why the test lives here. The floor is the
// counted run: the documents name the command word seventy-seven-plus times
// across their spans and fences, amberwalld and the compose form together
// (77 at this state).
func TestDocsNameRealCommands(t *testing.T) {
	checked := 0
	for _, doc := range docscheck.PublicDocs() {
		lines := docscheck.FencedLines(doc.Text)
		lines = append(lines, docscheck.CodeSpans(doc.Text)...)
		for _, line := range lines {
			for _, m := range amberwalldCommand.FindAllStringSubmatch(line, -1) {
				cmd := m[2]
				if m[1] != "" {
					cmd = "router"
				}
				if _, ok := commands[cmd]; !ok {
					t.Errorf("%s shows %q, which the CLI does not have", doc.Path, m[0])
					continue
				}
				if m[1] != "" {
					if _, ok := routerSubcommands[m[1]]; !ok {
						t.Errorf("%s shows %q, which `amberwalld router` does not have", doc.Path, m[0])
					}
				}
				checked++
			}
		}
	}
	if checked < 77 {
		t.Fatalf("checked only %d amberwalld commands across the public docs; too few to be the documentation (77 at this state)", checked)
	}
}

// TestTheTerminalHintsShowTheDocumentedCommands: backup refuses a terminal
// for its output, and restore a terminal for its input, with a sentence that
// ends in the command to run instead. A household copies that command into a
// shell, so it is a command line of the documents, byte for byte: the
// backup's writes a file named for the date and time, as README.md and the
// guide's "Backing up and restoring" do, so a new backup never replaces an
// older one; the restore's reads the guide's example file.
func TestTheTerminalHintsShowTheDocumentedCommands(t *testing.T) {
	fenced := map[string][]string{}
	for _, doc := range docscheck.PublicDocs() {
		for _, line := range docscheck.FencedLines(doc.Text) {
			fenced[doc.Path] = append(fenced[doc.Path], strings.TrimSpace(line))
		}
	}
	for _, tc := range []struct {
		name, hint, before string
		docs               []string
	}{
		{"backup", backupToTerminal, "Send it to a file: ", []string{"README.md", "docs/guide.md"}},
		{"restore", restoreFromTerminal, "for example: ", []string{"docs/guide.md"}},
	} {
		_, cmd, ok := strings.Cut(tc.hint, tc.before)
		if !ok || !strings.Contains(cmd, "amberwall-backup-") {
			t.Errorf("the %s hint %q has no command naming a dated backup after %q", tc.name, tc.hint, tc.before)
			continue
		}
		for _, path := range tc.docs {
			if !slices.Contains(fenced[path], cmd) {
				t.Errorf("%s has no command line %q, the one the %s hint shows", path, cmd, tc.name)
			}
		}
	}
}
