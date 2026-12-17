package version

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// pinnedGitEnv is the environment every git command this test runs gets: the
// developer's own config, signing and default-branch settings are out of the
// game (GIT_CONFIG_GLOBAL/GIT_CONFIG_NOSYSTEM), and identity and dates are
// fixed so a tag's describe output cannot drift with the clock.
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

// makeVersionIn copies this repository's Makefile into a fresh throwaway git
// repository with one commit, runs what setup asks of it there, and returns
// what `make -s version` prints in it.
func makeVersionIn(t *testing.T, setup func(dir string, git func(args ...string))) string {
	t.Helper()
	src, err := filepath.Abs(filepath.Join("..", "..", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	makefile, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Makefile"), makefile, 0o644); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = pinnedGitEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", "hello.txt")
	git("commit", "-q", "-m", "first")
	setup(dir, git)
	cmd := exec.Command("make", "-s", "version")
	cmd.Dir = dir
	cmd.Env = pinnedGitEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -s version: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

var shortSHA = regexp.MustCompile(`^[0-9a-f]{7,40}$`)

// TestMakeVersionIsTheTagWithoutItsV is the version string's failing-first
// test (docs spec DL2, ⚑3), run against throwaway git repositories: a bare
// short commit before the first tag, the tag without its v, git describe
// without its v after it, a non-v tag ignored (the local m3a-bench tag must
// never name a build), and -dirty on a dirty tree. The build stamp reads the
// same two words, so the Makefile stays the one definition.
func TestMakeVersionIsTheTagWithoutItsV(t *testing.T) {
	// A fixed date makes every commit's short sha deterministic only in
	// shape, so the no-tag case pins the shape and the equality of the two
	// words, and the tagged cases pin the version against the sha this run
	// just measured.
	noTag := makeVersionIn(t, func(_ string, _ func(args ...string)) {})
	v, commit, ok := strings.Cut(noTag, " ")
	if !ok || !shortSHA.MatchString(v) || !shortSHA.MatchString(commit) || v != commit {
		t.Fatalf("no tag: `make -s version` printed %q, want a bare short commit twice", noTag)
	}

	if out := makeVersionIn(t, func(_ string, git func(args ...string)) { git("tag", "v0.1.0") }); out != "0.1.0 "+commit {
		t.Errorf("on v0.1.0: `make -s version` printed %q, want %q", out, "0.1.0 "+commit)
	}

	after := makeVersionIn(t, func(dir string, git func(args ...string)) {
		git("tag", "v0.1.0")
		if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello again\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "hello.txt")
		git("commit", "-q", "-m", "second")
	})
	av, ac, ok := strings.Cut(after, " ")
	if !ok || av != "0.1.0-1-g"+ac || !shortSHA.MatchString(ac) {
		t.Errorf("one commit after v0.1.0: `make -s version` printed %q, want 0.1.0-1-g<sha> <sha>", after)
	}

	if out := makeVersionIn(t, func(_ string, git func(args ...string)) { git("tag", "m3a-bench") }); out != commit+" "+commit {
		t.Errorf("a non-v tag: `make -s version` printed %q, want the bare short commit %q — only v tags count", out, commit)
	}

	dirty := makeVersionIn(t, func(dir string, git func(args ...string)) {
		git("tag", "v0.1.0")
		if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("changed\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	if dirty != "0.1.0-dirty "+commit {
		t.Errorf("a dirty tree: `make -s version` printed %q, want %q", dirty, "0.1.0-dirty "+commit)
	}
}
