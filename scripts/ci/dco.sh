#!/usr/bin/env bash
# The DCO check (docs spec DL5, ⚑10): every non-merge commit in BASE..HEAD
# carries a Signed-off-by: trailer naming its author — the developer
# certificate of origin, the way contributions come in under the project's
# licence (CONTRIBUTING.md says how to make git add it: git commit -s).
#
# Dependabot's own commits are exempt: only its exact author name and
# address pair, because its sign-off names GitHub's support address, not the
# address it commits with.
#
# usage: scripts/ci/dco.sh BASE HEAD
# Exits 0 when every commit in the range is signed off, 1 with one line per
# unsigned commit otherwise, and 2 when BASE or HEAD does not name a commit.
# Merge commits are skipped: their authors did not write them.
set -euo pipefail

BASE="${1:?usage: dco.sh BASE HEAD}"
HEAD_REF="${2:?usage: dco.sh BASE HEAD}"

# A ref that names no commit is the caller's mistake, not a clean walk:
# refuse it before the walk, or the walk below would pass over nothing.
for ref in "$BASE" "$HEAD_REF"; do
  if ! git rev-parse --verify -q "$ref^{commit}" >/dev/null; then
    echo "dco.sh: $ref does not name a commit" >&2
    exit 2
  fi
done

fail=0
# The assignment, not a substitution in the for list: under set -e a $(…)
# in a for list is a gap, and a range that failed to resolve exited 0 over
# an empty walk (the final review's fail-open).
COMMITS="$(git rev-list --no-merges "$BASE..$HEAD_REF")"
for c in $COMMITS; do
  NAME="$(git show -s --format='%an' "$c")"
  EMAIL="$(git show -s --format='%ae' "$c")"
  # Dependabot signs off with support@github.com, so its exact author pair
  # is skipped: a human can forge an author pair no more than a sign-off line.
  if [ "$NAME" = "dependabot[bot]" ] &&
    [ "$EMAIL" = "49699333+dependabot[bot]@users.noreply.github.com" ]; then
    continue
  fi
  # A reader that reads to the end: grep -q can stop at the first match and
  # SIGPIPE its writer under pipefail (the RC-14 lesson, PR #2), and the
  # `if !` would read that as a missing sign-off.
  if ! git show -s --format='%B' "$c" | grep -Fx "Signed-off-by: $NAME <$EMAIL>" >/dev/null; then
    echo "$c by $NAME <$EMAIL> has no matching Signed-off-by: trailer"
    fail=1
  fi
done
exit "$fail"
