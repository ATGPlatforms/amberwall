#!/usr/bin/env bash
# The release check's binary govulncheck (docs spec DL3, check step 6), as a
# script so every branch is provable. The govulncheck binary itself must be
# on PATH (the workflow installs it with go install at the exact release the
# govulncheck workflow pins): running it through `go run` here would collapse
# its exit codes to 1, and "failed to run" would read as "no vulnerabilities".
#
# usage: scripts/release/govulncheck-binary.sh BINARY
# Exit 0: no vulnerabilities.
# Exit 1: anything else — any reported vulnerability, or a failure to run.
set -euo pipefail

fail() {
  echo "govulncheck-binary: $*" >&2
  exit 1
}

BINARY="${1:?usage: govulncheck-binary.sh BINARY}"
[ -x "$(command -v govulncheck)" ] || fail "govulncheck is not on PATH"
GOVULNCHECK="$(command -v govulncheck)"

OUT="$(mktemp)"
trap 'rm -f "$OUT"' EXIT
STATUS=0
"$GOVULNCHECK" -mode=binary "$BINARY" >"$OUT" 2>&1 || STATUS=$?

if [ "$STATUS" -eq 0 ]; then
  cat "$OUT"
  exit 0
fi
if [ "$STATUS" -ne 3 ]; then
  cat "$OUT" >&2
  fail "govulncheck exited $STATUS (3 means findings; anything else is a failure to run)"
fi

# Exit 3: findings. Any reported id fails the check, named.
IDS="$(grep -oE 'GO-[0-9]{4}-[0-9]+' "$OUT" | sort -u || true)"
[ -n "$IDS" ] || { cat "$OUT" >&2; fail "exit 3 but no vulnerability ids in the output"; }
cat "$OUT" >&2
fail "vulnerabilities found: $(printf '%s ' $IDS)"

