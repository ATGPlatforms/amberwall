package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// pinnedGitEnv keeps the throwaway repositories outside the developer's own
// git configuration (docs-lane plan, Global Constraints).
func pinnedGitEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GIT_") {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Amberwall Test",
		"GIT_AUTHOR_EMAIL=test@amberwall.invalid",
		"GIT_COMMITTER_NAME=Amberwall Test",
		"GIT_COMMITTER_EMAIL=test@amberwall.invalid",
		"GIT_AUTHOR_DATE=2026-10-07T12:00:00Z",
		"GIT_COMMITTER_DATE=2026-10-07T12:00:00Z",
	)
}

// run runs a script by name in dir with args, and returns its exit code and
// combined output. The scripts are this package's siblings.
func run(t *testing.T, dir, script string, args ...string) (int, string) {
	t.Helper()
	path, err := filepath.Abs(script)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, args...)
	cmd.Dir = dir
	cmd.Env = pinnedGitEnv()
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, string(out)
}

// releaseTree builds the files the scripts read: a CHANGELOG and an
// openapi.json, with the dating and version the case asks for.
func releaseTree(t *testing.T, changelog, openapiVersion string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "CHANGELOG.md"), []byte(changelog), 0o644); err != nil {
		t.Fatal(err)
	}
	api := filepath.Join(dir, "internal", "api")
	if err := os.MkdirAll(api, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(api, "openapi.json"), []byte(`{"info": {"version": "`+openapiVersion+`"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = pinnedGitEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// makeGit commits the tree and tags HEAD with each tag given, one commit per
// tag; an empty name makes an untagged commit (so a later tag can point at
// an ancestor).
func makeGit(t *testing.T, dir string, tags ...string) {
	t.Helper()
	gitIn(t, dir, "init", "-q", "-b", "main")
	for _, tag := range tags {
		if err := os.WriteFile(filepath.Join(dir, "commit.txt"), []byte(tag), 0o644); err != nil {
			t.Fatal(err)
		}
		gitIn(t, dir, "add", "commit.txt")
		message := tag
		if message == "" {
			message = "an untagged commit"
		}
		gitIn(t, dir, "commit", "-q", "-m", message)
		if tag != "" {
			gitIn(t, dir, "tag", tag)
		}
	}
}

const changelogDated = `# Changelog

## [0.1.0] - 2026-10-31

The first release.

- One thing.
`

const changelogUnreleased = `# Changelog

## [0.1.0] - Unreleased

The first release.

- One thing.
`

// TestCheckVersionAcceptsAFinalTagWithADate: the happy path of a final tag.
func TestCheckVersionAcceptsAFinalTagWithADate(t *testing.T) {
	dir := releaseTree(t, changelogDated, "0.1.0")
	makeGit(t, dir, "v0.1.0")
	gitIn(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	code, out := run(t, dir, "check-version.sh", "v0.1.0")
	if code != 0 {
		t.Fatalf("check-version on a dated final tag = %d, out: %s", code, out)
	}
}

// TestCheckVersionRefusesAFinalTagWithAnUnreleasedHeading is the spec's own
// example red: a final tag whose heading is not dated.
func TestCheckVersionRefusesAFinalTagWithAnUnreleasedHeading(t *testing.T) {
	dir := releaseTree(t, changelogUnreleased, "0.1.0")
	makeGit(t, dir, "v0.1.0")
	gitIn(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	code, out := run(t, dir, "check-version.sh", "v0.1.0")
	if code != 1 {
		t.Fatalf("check-version on an undated final heading = %d, want 1; out: %s", code, out)
	}
	if !strings.Contains(out, "a final tag needs a dated heading") {
		t.Fatalf("out = %q, want the dating refusal", out)
	}
}

// TestCheckVersionAcceptsAnRcWithAnUnreleasedHeading (⚑2): an RC is a
// pre-release of its base version, so the base's section and version serve.
func TestCheckVersionAcceptsAnRcWithAnUnreleasedHeading(t *testing.T) {
	dir := releaseTree(t, changelogUnreleased, "0.1.0")
	makeGit(t, dir, "v0.1.0-rc.1")
	gitIn(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	code, out := run(t, dir, "check-version.sh", "v0.1.0-rc.1")
	if code != 0 {
		t.Fatalf("check-version on an RC with an unreleased heading = %d, out: %s", code, out)
	}
}

// TestCheckVersionRefusesATagOnASideCommitNamedOriginMain (V-b1): the
// ancestry check resolved the bare name origin/main, and a tag of that name
// — which actions/checkout fetches — wins over the remote branch it shadows.
// A tag named origin/main on a side commit, with the release tag moved onto
// the same commit, passed the check while naming a commit no main holds. The
// check names refs/remotes/origin/main outright, as its guard above it
// always did.
func TestCheckVersionRefusesATagOnASideCommitNamedOriginMain(t *testing.T) {
	dir := releaseTree(t, changelogDated, "0.1.0")
	makeGit(t, dir, "first", "")
	gitIn(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	// Side work off main, carrying both the release tag and the tag named
	// origin/main: everything the exploit needs, nothing on any main.
	gitIn(t, dir, "checkout", "-q", "-b", "side")
	if err := os.WriteFile(filepath.Join(dir, "side.txt"), []byte("side\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "add", "side.txt")
	gitIn(t, dir, "commit", "-q", "-m", "side work")
	gitIn(t, dir, "tag", "v0.1.0")
	gitIn(t, dir, "tag", "origin/main")
	code, out := run(t, dir, "check-version.sh", "v0.1.0")
	if code != 1 {
		t.Fatalf("check-version with a tag named origin/main = %d, want 1; out: %s", code, out)
	}
	if !strings.Contains(out, "not on origin/main") {
		t.Fatalf("out = %q, want the ancestry refusal", out)
	}
}

// TestCheckVersionRefusesATagThatDoesNotNameHead (Review Focus 4): a tag
// pointing one commit away must fail, or the release would build and
// publish the wrong commit under the new version's name.
func TestCheckVersionRefusesATagThatDoesNotNameHead(t *testing.T) {
	dir := releaseTree(t, changelogDated, "0.1.0")
	makeGit(t, dir, "v0.1.0", "")
	code, out := run(t, dir, "check-version.sh", "v0.1.0")
	if code != 1 {
		t.Fatalf("check-version on a tag away from HEAD = %d, want 1; out: %s", code, out)
	}
	if !strings.Contains(out, "not the checked-out commit") {
		t.Fatalf("out = %q, want the tag-identity refusal", out)
	}
}

// TestCheckVersionRefusesAMalformedTag.
func TestCheckVersionRefusesAMalformedTag(t *testing.T) {
	dir := releaseTree(t, changelogDated, "0.1.0")
	makeGit(t, dir, "")
	code, out := run(t, dir, "check-version.sh", "0.1.0")
	if code != 1 || !strings.Contains(out, "is not vX.Y.Z") {
		t.Fatalf("check-version on a v-less tag = %d %q, want the shape refusal", code, out)
	}
}

// TestCheckVersionRefusesAVersionDisagreement: the tag and openapi.json must
// name the same version.
func TestCheckVersionRefusesAVersionDisagreement(t *testing.T) {
	dir := releaseTree(t, changelogDated, "0.2.0")
	makeGit(t, dir, "v0.1.0")
	gitIn(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	code, out := run(t, dir, "check-version.sh", "v0.1.0")
	if code != 1 || !strings.Contains(out, "info.version is not 0.1.0") {
		t.Fatalf("check-version on a version disagreement = %d %q", code, out)
	}
}

// TestCheckVersionDryRunTakesTheVersionFromOpenapi: with no tag (a dispatch
// or PR run) the version comes from openapi.json, and an unreleased heading
// is fine.
func TestCheckVersionDryRunTakesTheVersionFromOpenapi(t *testing.T) {
	dir := releaseTree(t, changelogUnreleased, "0.1.0")
	code, out := run(t, dir, "check-version.sh")
	if code != 0 {
		t.Fatalf("dry run = %d, out: %s", code, out)
	}
	if !strings.Contains(out, "0.1.0") {
		t.Fatalf("out = %q, want the version named", out)
	}
}

// TestCheckVersionDryRunRefusesAMissingSection.
func TestCheckVersionDryRunRefusesAMissingSection(t *testing.T) {
	dir := releaseTree(t, "# Changelog\n\n## [0.0.1] - 2026-01-01\n\nOld.\n", "0.1.0")
	code, out := run(t, dir, "check-version.sh")
	if code != 1 || !strings.Contains(out, "no ## [0.1.0] section") {
		t.Fatalf("dry run on a missing section = %d %q", code, out)
	}
}

// TestNotesCarriesTheSectionTheDigestAndTheVerifyCommand: the release notes
// are the CHANGELOG section, then the digest, then a runnable cosign verify
// naming the workflow that signed.
func TestNotesCarriesTheSectionTheDigestAndTheVerifyCommand(t *testing.T) {
	dir := releaseTree(t, changelogDated, "0.1.0")
	// V-b2: a non-default identity, so a notes.sh that ignored its third
	// argument and printed the repo's own workflow path could not pass — the
	// escaped, anchored regexp below is that argument's and nothing else's.
	const identity = "https://github.com/example/other/.github/workflows/release.yml@refs/tags/v9.9.9"
	code, out := run(t, dir, "notes.sh", "0.1.0", "sha256:"+strings.Repeat("a1", 32), identity)
	if code != 0 {
		t.Fatalf("notes = %d, out: %s", code, out)
	}
	for _, want := range []string{
		"## [0.1.0] - 2026-10-31",
		"- One thing.",
		"ghcr.io/atgplatforms/amberwall@sha256:" + strings.Repeat("a1", 32),
		`--certificate-identity-regexp "^https://github\.com/example/other/\.github/workflows/release\.yml@refs/tags/v9\.9\.9$"`,
		"--certificate-oidc-issuer \"https://token.actions.githubusercontent.com\"",
		"cosign verify",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("notes lack %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "0.0.1") || strings.Contains(out, "Unreleased") {
		t.Errorf("notes carry a section that is not this version's:\n%s", out)
	}
}

// TestNotesRefusesADigestThatIsNotOne.
func TestNotesRefusesADigestThatIsNotOne(t *testing.T) {
	dir := releaseTree(t, changelogDated, "0.1.0")
	code, out := run(t, dir, "notes.sh", "0.1.0", "latest")
	if code != 1 || !strings.Contains(out, "not a sha256 digest") {
		t.Fatalf("notes on a bad digest = %d %q", code, out)
	}
}

const composeOne = `services:
  amberwall:
    image: amberwall:dev
    container_name: amberwall
`

const composeTwo = `services:
  a:
    image: one:1
  b:
    image: two:2
`

// TestPinComposeReplacesTheOneImageLine.
func TestPinComposeReplacesTheOneImageLine(t *testing.T) {
	path, err := filepath.Abs("pin-compose.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "ghcr.io/atgplatforms/amberwall:0.1.0@sha256:"+strings.Repeat("b2", 32))
	cmd.Dir = t.TempDir()
	cmd.Stdin = strings.NewReader(composeOne)
	cmd.Env = pinnedGitEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pin-compose = %v\n%s", err, out)
	}
	got := string(out)
	if !strings.Contains(got, "image: ghcr.io/atgplatforms/amberwall:0.1.0@sha256:"+strings.Repeat("b2", 32)) {
		t.Errorf("the image line was not replaced:\n%s", got)
	}
	if strings.Count(got, "image: ") != 1 || !strings.Contains(got, "container_name: amberwall") {
		t.Errorf("the pinned copy changed more than the one line:\n%s", got)
	}
}

// TestPinComposeRefusesTwoImageLines: a compose file with two services would
// silently pin only one of them.
func TestPinComposeRefusesTwoImageLines(t *testing.T) {
	path, err := filepath.Abs("pin-compose.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "ghcr.io/atgplatforms/amberwall:0.1.0@sha256:"+strings.Repeat("b2", 32))
	cmd.Dir = t.TempDir()
	cmd.Stdin = strings.NewReader(composeTwo)
	cmd.Env = pinnedGitEnv()
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("pin-compose on two image lines went ahead:\n%s", out)
	}
	if !strings.Contains(string(out), "found 2") {
		t.Fatalf("out = %q, want the two-line refusal", out)
	}
}

// TestPinComposePinsTheRepositorysRealComposeFile: pin-compose must accept
// the shipped compose file — its own comment mentions `image:` — and change
// exactly its one image line, keeping the line's indentation and every other
// byte, line 4's comment included.
func TestPinComposePinsTheRepositorysRealComposeFile(t *testing.T) {
	pinned, err := os.ReadFile(filepath.Join("..", "..", "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	path, err := filepath.Abs("pin-compose.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "ghcr.io/atgplatforms/amberwall:0.1.0@sha256:"+strings.Repeat("7a", 32))
	cmd.Dir = t.TempDir()
	cmd.Stdin = strings.NewReader(string(pinned))
	cmd.Env = pinnedGitEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pin-compose on the real compose file = %v\n%s", err, out)
	}
	before := strings.Split(string(pinned), "\n")
	after := strings.Split(string(out), "\n")
	if len(before) != len(after) {
		t.Fatalf("pinned copy has %d lines, input has %d", len(after), len(before))
	}
	diff := -1
	for i := range before {
		if before[i] != after[i] {
			if diff != -1 {
				t.Fatalf("pinned copy changed lines %d and %d", diff+1, i+1)
			}
			diff = i
		}
	}
	if diff == -1 {
		t.Fatal("pin-compose changed nothing")
	}
	if !strings.HasPrefix(strings.TrimLeft(before[diff], " \t"), "image: ") {
		t.Fatalf("the changed line %d is not the image line: %q", diff+1, before[diff])
	}
	indent := before[diff][:len(before[diff])-len(strings.TrimLeft(before[diff], " \t"))]
	want := indent + "image: ghcr.io/atgplatforms/amberwall:0.1.0@sha256:" + strings.Repeat("7a", 32)
	if after[diff] != want {
		t.Fatalf("the image line became %q, want %q", after[diff], want)
	}
	// Line 4's comment names the image: line; it must survive byte-identical.
	if before[3] == "" || !strings.Contains(before[3], "image:") {
		t.Fatalf("line 4 of the real compose file is not the comment: %q", before[3])
	}
	if before[3] != after[3] {
		t.Fatalf("line 4's comment changed: %q -> %q", before[3], after[3])
	}
}

// TestNotesServesAnRcFromItsBaseVersionsSection: an RC's notes are its base
// version's CHANGELOG section, and the verify identity keeps the RC's own
// tag (docs spec DL3 step 2).
func TestNotesServesAnRcFromItsBaseVersionsSection(t *testing.T) {
	dir := releaseTree(t, changelogUnreleased, "0.1.0")
	code, out := run(t, dir, "notes.sh", "0.1.0-rc.1", "sha256:"+strings.Repeat("cd", 32))
	if code != 0 {
		t.Fatalf("notes on an RC = %d, out: %s", code, out)
	}
	for _, want := range []string{
		"## [0.1.0] - Unreleased",
		"ghcr.io/atgplatforms/amberwall@sha256:" + strings.Repeat("cd", 32),
		`--certificate-identity-regexp "^https://github\.com/ATGPlatforms/amberwall/\.github/workflows/release\.yml@refs/tags/v0\.1\.0-rc\.1$"`,
		"cosign verify",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("notes lack %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "## [0.1.0-rc.1]") {
		t.Errorf("notes looked up the RC's own section:\n%s", out)
	}
}

// TestCheckVersionRefusesATagOffOriginMain: the workflow's checkout
// re-points refs/tags/<tag> at github.sha and checks that out, so "the tag
// names the checked-out commit" holds by construction there. What can
// still be wrong is the commit the tag was cut on: require it on
// origin/main, or publish pushes and signs whatever the tag names.
func TestCheckVersionRefusesATagOffOriginMain(t *testing.T) {
	dir := releaseTree(t, changelogDated, "0.1.0")
	makeGit(t, dir, "", "intermediate")
	gitIn(t, dir, "tag", "v0.1.0", "HEAD")
	gitIn(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD~1")
	code, out := run(t, dir, "check-version.sh", "v0.1.0")
	if code != 1 {
		t.Fatalf("check-version on a tag off origin/main = %d, out: %s", code, out)
	}
	if !strings.Contains(out, "not on origin/main") {
		t.Fatalf("out = %q, want the origin/main refusal", out)
	}
}

// TestCheckVersionRefusesAMissingOriginMain: without refs/remotes/origin/main
// the ancestry check cannot run; the script must refuse, not pass.
func TestCheckVersionRefusesAMissingOriginMain(t *testing.T) {
	dir := releaseTree(t, changelogDated, "0.1.0")
	makeGit(t, dir, "v0.1.0")
	code, out := run(t, dir, "check-version.sh", "v0.1.0")
	if code != 1 {
		t.Fatalf("check-version with no origin/main = %d, out: %s", code, out)
	}
	if !strings.Contains(out, "origin/main is not fetched") {
		t.Fatalf("out = %q, want the not-fetched refusal", out)
	}
}

// TestReleaseUploadsTheEnvFileAsEnvExample (b9, docs spec §6.5): GitHub
// renames an uploaded leading-dot file — .env.example becomes
// default.env.example — and the guide's Install says `cp env.example .env`.
// The workflow must copy the repo's .env.example to $RUNNER_TEMP/env.example
// and upload that name, beside the pinned compose file.
func TestReleaseUploadsTheEnvFileAsEnvExample(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(body)
	if !strings.Contains(wf, `cp deploy/compose/.env.example "$RUNNER_TEMP/env.example"`) {
		t.Error("release.yml does not copy .env.example to $RUNNER_TEMP/env.example")
	}
	if !strings.Contains(wf, `"$RUNNER_TEMP/docker-compose.yml" "$RUNNER_TEMP/env.example"`) {
		t.Error("release.yml does not upload docker-compose.yml and env.example by those names")
	}
}
