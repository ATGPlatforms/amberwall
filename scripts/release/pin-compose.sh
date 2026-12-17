#!/usr/bin/env bash
# The release's attached compose file (docs spec DL3): the repository's copy
# with its one image: line replaced by the release's tag-and-digest
# reference. It refuses anything but exactly that one change.
#
# usage: scripts/release/pin-compose.sh IMAGE-REF < COMPOSE-FILE > PINNED
# Exits 0 and prints the pinned copy; exits 1 if the input has no image:
# line, or more than one.
set -euo pipefail

fail() {
  echo "pin-compose: $*" >&2
  exit 1
}

IMAGE="${1:?usage: pin-compose.sh IMAGE-REF < compose-file > pinned}"
INPUT="$(cat)"
COUNT="$(printf '%s\n' "$INPUT" | awk '/^[[:space:]]*image:/ { n++ } END { print n + 0 }')"
[ "$COUNT" -eq 1 ] || fail "expected exactly one image: line, found $COUNT"
printf '%s\n' "$INPUT" | sed -E "s|^([[:space:]]*)image:.*|\1image: $IMAGE|"
