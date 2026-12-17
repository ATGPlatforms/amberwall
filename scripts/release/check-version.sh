#!/usr/bin/env bash
# Release check steps 1-3 (docs spec DL3): the tag is well-formed and names
# the checked-out commit and a commit on origin/main, the CHANGELOG has
# this version's section with the dating its kind needs, and openapi.json's
# info.version agrees.
#
# usage: scripts/release/check-version.sh [TAG]
# With a TAG (a push of vX.Y.Z or vX.Y.Z-rc.N): all three steps. Without one
# (a dry run, by dispatch or on a PR): step 1 is skipped and the version
# comes from openapi.json's info.version.
# Exits 0 when every step passes, 1 with one line saying why not.
set -euo pipefail

fail() {
  echo "check-version: $*" >&2
  exit 1
}

TAG="${1:-}"
if [ -n "$TAG" ]; then
  [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] ||
    fail "$TAG is not vX.Y.Z or vX.Y.Z-rc.N"
  HEAD_SHA="$(git rev-parse HEAD)"
  TAG_SHA="$(git rev-parse "${TAG}^{commit}")" ||
    fail "$TAG does not name a commit"
  [ "$HEAD_SHA" = "$TAG_SHA" ] ||
    fail "$TAG names $TAG_SHA, not the checked-out commit $HEAD_SHA"
  # Under actions/checkout the tag is re-pointed at github.sha, so "names
  # the checked-out commit" holds by construction there; what can still be
  # wrong is where the tag was cut. Require its commit to sit on origin/main
  # (checkout's fetch-depth: 0 already fetches refs/remotes/origin/*).
  git rev-parse --verify -q refs/remotes/origin/main >/dev/null ||
    fail "origin/main is not fetched"
  # refs/remotes/ outright: a fetched tag named origin/main (V-b1) would
  # win the bare name's resolution and vouch for a commit no main holds.
  git merge-base --is-ancestor "$TAG_SHA" refs/remotes/origin/main ||
    fail "$TAG names $TAG_SHA, which is not on origin/main"
  VERSION="${TAG#v}"
  if [[ "$TAG" =~ -rc\.[0-9]+$ ]]; then
    FINAL=no
  else
    FINAL=yes
  fi
else
  # sed reads its input to the end: no early-exit reader under pipefail.
  VERSION="$(sed -n 's/.*"version": "\([^"]*\)".*/\1/p' internal/api/openapi.json | sed -n '1p')"
  [ -n "$VERSION" ] || fail "openapi.json carries no info.version to dry-run against"
  FINAL=no
fi

BASE_VERSION="$VERSION"
if [[ "$TAG" =~ -rc\.[0-9]+$ ]]; then
  BASE_VERSION="${VERSION%-rc.*}"
fi

# The CHANGELOG section: every line of it, from its heading to the next.
# An RC is a pre-release of its base version, so its section and openapi's
# version are the base's.
SECTION="$(awk -v h="## [$BASE_VERSION]" 'index($0, h) == 1 { f = 1; next } /^## / { f = 0 } f' CHANGELOG.md)"
[ -n "$SECTION" ] || fail "CHANGELOG.md has no ## [$BASE_VERSION] section"

HEADING="$(grep -F "## [$BASE_VERSION]" CHANGELOG.md | sed -n '1p')"
if [ "$FINAL" = yes ]; then
  [[ "$HEADING" =~ ^##\ \[[0-9a-z.]+\]\ -\ [0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] ||
    fail "a final tag needs a dated heading: ## [$BASE_VERSION] - YYYY-MM-DD, not: $HEADING"
else
  # An RC, or a dry run: the heading may still say Unreleased (⚑2).
  [[ "$HEADING" =~ ^##\ \[[0-9a-z.]+\]\ -\ (Unreleased|[0-9]{4}-[0-9]{2}-[0-9]{2})$ ]] ||
    fail "$HEADING needs - Unreleased or a date after the version"
fi

grep -q "\"version\": \"$BASE_VERSION\"" internal/api/openapi.json ||
  fail "openapi.json's info.version is not $BASE_VERSION"
echo "check-version: $VERSION is the tag, and [$BASE_VERSION] is the CHANGELOG's newest section and openapi.json's version"
