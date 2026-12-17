package docscheck

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// exactAWName matches a Go string literal that is exactly a setting name —
// the closing quote straight after it. The looser prefix form would also
// catch `amberwalld router credentials`' printed
// "AW_ROUTER_BACKUP_PASSWORD=%s\n" line and the error strings that begin
// with a name, which are not settings.
var exactAWName = regexp.MustCompile(`"AW_[A-Z0-9_]+"`)

var composeAWName = regexp.MustCompile(`\$\{(AW_[A-Z0-9_]+)`)
var envExampleAWName = regexp.MustCompile(`(?m)^(#?)(AW_[A-Z0-9_]+)=`)
var awHeading = regexp.MustCompile(`(?m)^### (AW_[A-Z0-9_]+)\s*$`)

// TestDocsSettingsMatchTheCode is check 1 (docs spec §4): every setting the
// code reads is documented, and every documented setting is read. The code
// side is the exact-literal set of the non-test Go under cmd/ and internal/
// (24 names at the base; AW_BIND_ADDR joined with §6.7 N1), every ${AW_…}
// the compose file passes, and every name .env.example names. The doc side
// is the AW_* H3 headings of the configuration reference. Each side must
// contain the other, and the floor is the counted run: 25 a side.
func TestDocsSettingsMatchTheCode(t *testing.T) {
	code := map[string]bool{}
	err := filepath.WalkDir(filepath.Join(root, "cmd"), func(path string, d os.DirEntry, err error) error {
		return collectAWNames(path, d, err, code)
	})
	if err != nil {
		t.Fatal(err)
	}
	err = filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d os.DirEntry, err error) error {
		return collectAWNames(path, d, err, code)
	})
	if err != nil {
		t.Fatal(err)
	}
	compose, err := os.ReadFile(filepath.Join(root, "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range composeAWName.FindAllSubmatch(compose, -1) {
		code[string(m[1])] = true
	}
	envExample, err := os.ReadFile(filepath.Join(root, "deploy", "compose", ".env.example"))
	if err != nil {
		t.Fatal(err)
	}
	envNames := 0
	for _, m := range envExampleAWName.FindAllSubmatch(envExample, -1) {
		code[string(m[2])] = true
		envNames++
	}
	doc := map[string]bool{}
	for _, d := range PublicDocs() {
		if d.Path != "docs/configuration.md" {
			continue
		}
		for _, m := range awHeading.FindAllStringSubmatch(d.Text, -1) {
			doc[m[1]] = true
		}
	}
	// The comparisons come first, so a side that drifts names the drift; the
	// floors then catch a walk that examined nothing.
	for name := range code {
		if !doc[name] {
			t.Errorf("%s is read by the code but has no AW_* heading in docs/configuration.md", name)
		}
	}
	for name := range doc {
		if !code[name] {
			t.Errorf("%s is documented but the code never reads it", name)
		}
	}
	if len(code) < 25 {
		t.Fatalf("the code side found only %d setting names; too few to be the binary's set (25 at this state)", len(code))
	}
	if len(doc) < 25 {
		t.Fatalf("the doc side found only %d AW_* headings; too few to be the reference (25 at this state)", len(doc))
	}
	if envNames < 3 {
		t.Fatalf("deploy/compose/.env.example gave only %d AW_ names; too few (3 at this state)", envNames)
	}
}

func collectAWNames(path string, d os.DirEntry, err error, out map[string]bool) error {
	if err != nil {
		return err
	}
	if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, m := range exactAWName.FindAll(b, -1) {
		out[string(m[1:len(m)-1])] = true // both ends are the quotes the regex pinned
	}
	return nil
}

// TestDocsNameTheSupportedVersions is check 6: the guide's Routers and
// versions section carries the floor and the ceiling the code holds, and the
// README carries the floor — so a bench that raises TestedVersion drags the
// guide with it. The constants come from internal/routeros itself, never a
// copy.
func TestDocsNameTheSupportedVersions(t *testing.T) {
	section := ""
	for _, d := range PublicDocs() {
		if d.Path != "docs/guide.md" {
			continue
		}
		var ok bool
		if section, ok = Section(d.Text, "Routers and versions"); !ok {
			t.Fatal("docs/guide.md has no \"## Routers and versions\" section")
		}
	}
	if !strings.Contains(section, routeros.MinVersion) {
		t.Errorf("the guide's Routers and versions section does not name the minimum version %s", routeros.MinVersion)
	}
	if !strings.Contains(section, routeros.TestedVersion) {
		t.Errorf("the guide's Routers and versions section does not name the tested version %s", routeros.TestedVersion)
	}
	for _, d := range PublicDocs() {
		if d.Path == "README.md" && !strings.Contains(d.Text, routeros.MinVersion) {
			t.Errorf("README.md does not name the minimum RouterOS version %s", routeros.MinVersion)
		}
	}
}
