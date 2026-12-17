package reconcile

// R-C-3 (Wave C fix round 1, item B): the household-visible prose — the
// menu nouns and fixed rule phrases the review surface shows, and the
// risky/finding sentences the preview warns with — must never carry a
// developer or RouterOS name. §4.3's ruling: the household switched on
// "Remote access", not a VPN; they review changes on Maintain's own words.
// When one of these names is the RIGHT word it is a rendered RouterOS
// object identity (internal/render's list names) or developer-facing error
// text, and neither is prose this test walks.
//
// Structural, by AST: the maps' VALUES, the sentence of every finding call
// (p.fatal, p.risky and p.strand, anywhere in this package) and the Message
// of every Finding built outside them (cacheSizeNote's memory note) are
// scanned for the banned names. Exemptions are keyed by the map key or the
// finding id — never by line, which drifts — and a stale exemption key fails
// by name, the same shape as web/src's F11 guard (failed-reads.test.ts).
// (Wave D gate 1: fatal was invisible to the walk until now, yet fatal
// appends the same Finding risky does — predict.go's nine household-visible
// fatal sentences were unscanned.) A rule id or a sentence that is not a
// string literal fails, because this scan cannot read it (M5c spec §4.1).

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// bannedInsensitive matches RouterOS jargon in any case; bannedSensitive
// matches the two screen names, which are always capitalised — a plain
// "maintains" must not trip the scan.
var bannedInsensitive = []string{"vpn", "wireguard", "kid-control", "fasttrack"}
var bannedSensitive = []string{"Takeover", "Maintain"}

type proseViolation struct {
	source string // "describe.go", the finding method ("fatal", "risky", "strand"), or the function that builds the Finding
	key    string // the map key or the finding id
	value  string // the prose that tripped the scan
	word   string // which banned name it carries
}

func bannedWordIn(s string) string {
	lower := strings.ToLower(s)
	for _, b := range bannedInsensitive {
		if strings.Contains(lower, b) {
			return b
		}
	}
	for _, b := range bannedSensitive {
		if strings.Contains(s, b) {
			return b
		}
	}
	return ""
}

// exemptions: source + map key / finding id → why the name is allowed.
// Stale keys fail the test, so a renamed or deleted site cannot leave a
// dormant exemption behind.
var proseExemptions = map[string]string{}

func TestHouseholdProseNamesNoDeveloperOrRouterOSNames(t *testing.T) {
	fset := token.NewFileSet()
	describeFile, err := parser.ParseFile(fset, "describe.go", nil, 0)
	if err != nil {
		t.Fatalf("parse describe.go: %v", err)
	}

	var violations []proseViolation
	seen := map[string]bool{}

	scanMap := func(src string, file *ast.File) {
		ast.Inspect(file, func(n ast.Node) bool {
			spec, ok := n.(*ast.ValueSpec)
			if !ok || len(spec.Names) != 1 || len(spec.Values) != 1 {
				return true
			}
			mapLit, ok := spec.Values[0].(*ast.CompositeLit)
			if !ok {
				return true
			}
			switch spec.Names[0].Name {
			case "phrases", "fixedNames", "clearedPhrases", "interfaceNames", "interfaceListNames", "listNames":
			default:
				return true
			}
			for _, elt := range mapLit.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				keyLit, keyOK := kv.Key.(*ast.BasicLit)
				valLit, valOK := kv.Value.(*ast.BasicLit)
				if !keyOK || !valOK {
					continue
				}
				key := spec.Names[0].Name + ":" + keyLit.Value
				seen[key] = true
				word := bannedWordIn(valLit.Value)
				if word != "" {
					violations = append(violations, proseViolation{source: src, key: key, value: valLit.Value, word: word})
				}
			}
			return true
		})
	}
	scanMap("describe.go", describeFile)

	// Every finding call in this package, from the walk the warning census
	// uses (packageFindingCalls, warningcensus_test.go): the finding id is the
	// rule literal, the prose is the format literal. fatal and strand append
	// the same Finding risky does, so their sentences are the same
	// household-visible prose and the walk scans them the same way (Wave D
	// gate 1). A call whose rule or format is not a string literal is not
	// skipped: a sentence split with + or chosen at run time would carry a
	// banned name straight past this scan (M5c spec §4.1).
	var unreadable []string
	for _, c := range packageFindingCalls(t) {
		if c.rule == nil || c.format == nil {
			unreadable = append(unreadable, fmt.Sprintf("p.%s at %s", c.method, c.at))
			continue
		}
		key := c.method + ":" + c.rule.Value
		seen[key] = true
		if word := bannedWordIn(c.format.Value); word != "" {
			violations = append(violations, proseViolation{source: c.method, key: key, value: c.format.Value, word: word})
		}
	}
	// Every Finding built outside the finding methods (packageFindingLiterals,
	// warningcensus_test.go): the review's memory note, today. Its Message is
	// household-visible prose, keyed by the function that builds it and its
	// rule literal, and its Rule and Message must be string literals too.
	for _, f := range packageFindingLiterals(t) {
		if f.rule == nil || f.message == nil {
			unreadable = append(unreadable, fmt.Sprintf("the Finding %s builds at %s", f.owner, f.at))
			continue
		}
		key := f.owner + ":" + f.rule.Value
		seen[key] = true
		if word := bannedWordIn(f.message.Value); word != "" {
			violations = append(violations, proseViolation{source: f.owner, key: key, value: f.message.Value, word: word})
		}
	}

	t.Run("the walk reads the cleared phrases", func(t *testing.T) {
		for k := range seen {
			if strings.HasPrefix(k, "clearedPhrases:") {
				return
			}
		}
		t.Fatal("the walk saw no clearedPhrases key, so a renamed map would leave its phrases unscanned")
	})
	t.Run("exemption keys are live", func(t *testing.T) {
		var stale []string
		for k := range proseExemptions {
			if !seen[k] {
				stale = append(stale, k)
			}
		}
		if len(stale) > 0 {
			t.Fatalf("%d stale exemption key(s) match no live site — delete them: %v", len(stale), stale)
		}
	})

	t.Run("no banned name in household prose", func(t *testing.T) {
		for _, v := range violations {
			if _, exempt := proseExemptions[v.key]; exempt {
				continue
			}
			t.Errorf("%s %s carries %q in household prose: %s — use the household name (§4.3), or exempt this key with its reason",
				v.source, v.key, v.word, v.value)
		}
	})

	t.Run("every finding's rule and sentence is a literal", func(t *testing.T) {
		for _, u := range unreadable {
			t.Errorf("%s: its rule id or its sentence is not a string literal, so this scan cannot read it: write each as one literal", u)
		}
	})
}
