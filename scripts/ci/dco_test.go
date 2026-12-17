package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// pinnedGitEnv keeps the throwaway repositories this test builds outside the
// developer's own git configuration (docs-lane plan, Global Constraints).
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
		"GIT_AUTHOR_NAME=Ajay Author",
		"GIT_AUTHOR_EMAIL=ajay@example.com",
		"GIT_COMMITTER_NAME=Ajay Author",
		"GIT_COMMITTER_EMAIL=ajay@example.com",
		"GIT_AUTHOR_DATE=2026-10-07T12:00:00Z",
		"GIT_COMMITTER_DATE=2026-10-07T12:00:00Z",
	)
}

// repo builds a throwaway repository with a first, signed commit, runs the
// setup (which may add commits, a wrong sign-off, a merge), and returns the
// directory.
func repo(t *testing.T, setup func(dir string, git func(args ...string))) string {
	t.Helper()
	dir := t.TempDir()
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
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("first\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", "a.txt")
	git("commit", "-q", "-m", "first", "-s")
	setup(dir, git)
	return dir
}

// runDCO runs the script the way the workflow does, against a repository it
// is given.
func runDCO(t *testing.T, dir, base, head string) (int, string) {
	t.Helper()
	script, err := filepath.Abs("dco.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(script, base, head)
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

// rev resolves a revision to its sha, failing the test otherwise. The
// base rows below pass BASE by sha: a range that resolves is part of what
// is under test.
func rev(t *testing.T, dir, ref string) string {
	t.Helper()
	cmd := exec.Command("git", "rev-parse", ref)
	cmd.Dir = dir
	cmd.Env = pinnedGitEnv()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git rev-parse %s: %v", ref, err)
	}
	return strings.TrimSpace(string(out))
}

// TestDCOAcceptsSignedCommits: a wholly signed-off range passes, and the
// check really walked the range (two commits).
func TestDCOAcceptsSignedCommits(t *testing.T) {
	dir := repo(t, func(dir string, git func(args ...string)) {
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("second\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "a.txt")
		git("commit", "-q", "-m", "second", "-s")
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("third\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "a.txt")
		git("commit", "-q", "-m", "third", "-s")
	})
	// BASE is the root commit below the two under test, by sha: a base
	// that resolves is part of what is under test — with an unresolvable
	// one the old script failed open (the final review's finding).
	base := rev(t, dir, "HEAD~2")
	code, out := runDCO(t, dir, base, "HEAD")
	if code != 0 {
		t.Fatalf("dco.sh on two signed commits = %d, out: %s", code, out)
	}
}

// TestDCORefusesAnUnsignedCommit: the certificate is per commit, so one
// unsigned commit in an otherwise signed range fails, naming it.
func TestDCORefusesAnUnsignedCommit(t *testing.T) {
	dir := repo(t, func(dir string, git func(args ...string)) {
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("unsigned\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "a.txt")
		git("commit", "-q", "-m", "no sign-off here")
	})
	code, out := runDCO(t, dir, "HEAD~1", "HEAD")
	if code != 1 {
		t.Fatalf("dco.sh on an unsigned commit = %d, want 1; out: %s", code, out)
	}
	if !strings.Contains(out, "no matching Signed-off-by:") || !strings.Contains(out, "ajay@example.com") {
		t.Fatalf("out = %q, want the commit named with its author", out)
	}
}

// TestDCORefusesASignOffWithAnotherEmail: a sign-off is the author's own —
// the same name over a different address does not certify the commit.
func TestDCORefusesASignOffWithAnotherEmail(t *testing.T) {
	dir := repo(t, func(dir string, git func(args ...string)) {
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("wrong signer\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "a.txt")
		git("commit", "-q", "-m", "someone else signed this", "-s")
		git("commit", "-q", "--amend", "-m", `someone else signed this

Signed-off-by: Ajay Author <else@example.com>`)
	})
	code, out := runDCO(t, dir, "HEAD~1", "HEAD")
	if code != 1 {
		t.Fatalf("dco.sh on another email's sign-off = %d, want 1; out: %s", code, out)
	}
	if !strings.Contains(out, "no matching Signed-off-by:") {
		t.Fatalf("out = %q, want the refusal", out)
	}
}

// TestDCOSkipsMergeCommits: a merge commit's author is the merger, not the
// contributor; the commits it merged are checked in their own right.
func TestDCOSkipsMergeCommits(t *testing.T) {
	dir := repo(t, func(dir string, git func(args ...string)) {
		git("checkout", "-q", "-b", "side")
		if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte("side\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "b.txt")
		git("commit", "-q", "-m", "side work", "-s")
		git("checkout", "-q", "main")
		git("merge", "-q", "--no-ff", "-m", "merge the side work", "side")
	})
	// The merge commit itself carries no sign-off; the range over the side
	// commit and the merge must pass because the merge is skipped and the
	// side commit is signed. BASE is the root commit below them, by sha — a
	// base that resolves is part of what is under test. (V-b4: the second
	// range below was HEAD^..HEAD, which on this merge is the same range as
	// this one — HEAD^ is HEAD~1, the root — so it tested nothing the first
	// call did not.)
	base := rev(t, dir, "HEAD~1")
	code, out := runDCO(t, dir, base, "HEAD")
	if code != 0 {
		t.Fatalf("dco.sh over a merge = %d, want 0 (merges are skipped); out: %s", code, out)
	}
	// And the merge alone — side..HEAD holds the merge and nothing else,
	// because the side branch's tip is its other parent — passes for the
	// same reason.
	code, out = runDCO(t, dir, rev(t, dir, "side"), "HEAD")
	if code != 0 {
		t.Fatalf("dco.sh on the merge alone = %d, want 0; out: %s", code, out)
	}
}

// TestDCORefusesAnUnsignedCommitBelowASignedTip: the walk covers the whole
// range, so an unsigned commit below the tip is reported even though the
// tip itself is signed — a check of the newest commit only would pass.
func TestDCORefusesAnUnsignedCommitBelowASignedTip(t *testing.T) {
	var unsigned string
	dir := repo(t, func(dir string, git func(args ...string)) {
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("unsigned\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "a.txt")
		git("commit", "-q", "-m", "no sign-off here")
		unsigned = rev(t, dir, "HEAD")
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("signed tip\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "a.txt")
		git("commit", "-q", "-m", "signed tip", "-s")
	})
	base := rev(t, dir, "HEAD~2")
	code, out := runDCO(t, dir, base, "HEAD")
	if code != 1 {
		t.Fatalf("dco.sh with an unsigned commit below a signed tip = %d, want 1; out: %s", code, out)
	}
	if !strings.Contains(out, unsigned) || !strings.Contains(out, "no matching Signed-off-by:") {
		t.Fatalf("out = %q, want the unsigned commit %s named", out, unsigned)
	}
}

// TestDCOChecksOnlyTheRange: an unsigned commit below BASE lies outside
// the range and is not reported — a walk of HEAD's whole history would
// refuse it.
func TestDCOChecksOnlyTheRange(t *testing.T) {
	dir := repo(t, func(dir string, git func(args ...string)) {
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("before the base\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "a.txt")
		git("commit", "-q", "-m", "unsigned, below the base")
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("signed\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "a.txt")
		git("commit", "-q", "-m", "signed tip", "-s")
	})
	base := rev(t, dir, "HEAD~1")
	code, out := runDCO(t, dir, base, "HEAD")
	if code != 0 {
		t.Fatalf("dco.sh over a range with only a signed commit = %d, want 0; out: %s", code, out)
	}
}

// TestDCORefusesASignOffWithAnotherName: a sign-off is the author's own —
// the author's address over another name does not certify the commit.
func TestDCORefusesASignOffWithAnotherName(t *testing.T) {
	dir := repo(t, func(dir string, git func(args ...string)) {
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("wrong name\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "a.txt")
		git("commit", "-q", "-m", "someone else signed this", "-s")
		git("commit", "-q", "--amend", "-m", `someone else signed this

Signed-off-by: Ada Author <ajay@example.com>`)
	})
	base := rev(t, dir, "HEAD~1")
	code, out := runDCO(t, dir, base, "HEAD")
	if code != 1 {
		t.Fatalf("dco.sh on another name's sign-off = %d, want 1; out: %s", code, out)
	}
	if !strings.Contains(out, "no matching Signed-off-by:") {
		t.Fatalf("out = %q, want the refusal", out)
	}
}

// TestDCOSkipsDependabotCommits: Dependabot signs off with
// support@github.com, which matches its author name but not its address, so
// the check exempts that exact author pair.
func TestDCOSkipsDependabotCommits(t *testing.T) {
	dir := repo(t, func(dir string, git func(args ...string)) {
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("bump\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "a.txt")
		git("commit", "-q",
			"--author", "dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
			"-m", `Bump a dependency from 1.0.0 to 1.0.1

Signed-off-by: dependabot[bot] <support@github.com>`)
	})
	base := rev(t, dir, "HEAD~1")
	code, out := runDCO(t, dir, base, "HEAD")
	if code != 0 {
		t.Fatalf("dco.sh on a Dependabot commit = %d, want 0; out: %s", code, out)
	}
	if out != "" {
		t.Fatalf("dco.sh on a Dependabot commit printed %q, want nothing", out)
	}
}

// TestDCORefusesTheDependabotNameWithAnotherEmail: the exemption is the exact
// author pair — Dependabot's name over another address is not exempt.
func TestDCORefusesTheDependabotNameWithAnotherEmail(t *testing.T) {
	dir := repo(t, func(dir string, git func(args ...string)) {
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("another email\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "a.txt")
		git("commit", "-q", "--author", "dependabot[bot] <bot@example.com>", "-m", "no sign-off here")
	})
	base := rev(t, dir, "HEAD~1")
	code, out := runDCO(t, dir, base, "HEAD")
	if code != 1 {
		t.Fatalf("dco.sh on Dependabot's name with another email = %d, want 1; out: %s", code, out)
	}
	if !strings.Contains(out, "bot@example.com") || !strings.Contains(out, "no matching Signed-off-by:") {
		t.Fatalf("out = %q, want the commit refused by its author pair", out)
	}
}

// TestDCORefusesTheDependabotEmailUnderAnotherName: the exemption is the exact
// author pair — Dependabot's address under another name is not exempt.
func TestDCORefusesTheDependabotEmailUnderAnotherName(t *testing.T) {
	dir := repo(t, func(dir string, git func(args ...string)) {
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("another name\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", "a.txt")
		git("commit", "-q", "--author", "mallory <49699333+dependabot[bot]@users.noreply.github.com>", "-m", "no sign-off here")
	})
	base := rev(t, dir, "HEAD~1")
	code, out := runDCO(t, dir, base, "HEAD")
	if code != 1 {
		t.Fatalf("dco.sh on Dependabot's email under another name = %d, want 1; out: %s", code, out)
	}
	if !strings.Contains(out, "mallory") || !strings.Contains(out, "no matching Signed-off-by:") {
		t.Fatalf("out = %q, want the commit refused by its author pair", out)
	}
}

// TestDCOExitsTwoOnAnUnresolvableBase: a base that names no commit is the
// caller's mistake, not a clean walk — the script refuses with 2 instead
// of failing open over zero commits (the final review's finding).
func TestDCOExitsTwoOnAnUnresolvableBase(t *testing.T) {
	dir := repo(t, func(_ string, _ func(args ...string)) {})
	code, out := runDCO(t, dir, "origin/main", "HEAD")
	if code != 2 {
		t.Fatalf("dco.sh on an unresolvable base = %d, want 2; out: %s", code, out)
	}
	if !strings.Contains(out, "origin/main") {
		t.Fatalf("out = %q, want the base named", out)
	}
}

// TestTheDCOStepNamesTheBaseRefOutright (R16): with fetch-depth 0, checkout
// keeps branches under refs/remotes/origin/, so the dco job must pass
// refs/remotes/origin/<base>. A bare refs/remotes/<base> names nothing on a
// runner, and dco.sh would exit 2 on every PR once the repository is public
// — the job is skipped while it is private, so no run catches a wrong value.
func TestTheDCOStepNamesTheBaseRefOutright(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(body)
	if !strings.Contains(wf, "BASE_REF: refs/remotes/origin/${{ github.base_ref }}") {
		t.Error("ci.yml's dco step does not set BASE_REF to refs/remotes/origin/<base> outright")
	}
	if !strings.Contains(wf, `scripts/ci/dco.sh "$BASE_REF" "$HEAD_SHA"`) {
		t.Error(`ci.yml's dco step does not pass "$BASE_REF" to dco.sh`)
	}
}
