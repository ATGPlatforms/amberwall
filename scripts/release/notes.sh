#!/usr/bin/env bash
# Release notes (docs spec DL3): the CHANGELOG's section for this version,
# then the image digest, then the command that verifies the image's
# signature.
#
# usage: scripts/release/notes.sh VERSION DIGEST [CERTIFICATE-IDENTITY]
# VERSION without its v (0.1.0, 0.1.0-rc.1). CERTIFICATE-IDENTITY is what
# the workflow read from github.workflow_ref; without it the tag's own
# pattern is built from VERSION.
set -euo pipefail

fail() {
  echo "notes: $*" >&2
  exit 1
}

VERSION="${1:?usage: notes.sh VERSION DIGEST [CERTIFICATE-IDENTITY]}"
DIGEST="${2:?usage: notes.sh VERSION DIGEST [CERTIFICATE-IDENTITY]}"
IDENTITY="${3:-https://github.com/ATGPlatforms/amberwall/.github/workflows/release.yml@refs/tags/v$VERSION}"
[[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "$DIGEST is not a sha256 digest"

# An RC is a pre-release of its base version (docs spec DL3 step 2): its
# section is the base's, `## [0.1.0]` for 0.1.0-rc.1. The verify identity
# keeps the RC's own tag.
BASE="${VERSION%-rc.*}"
SECTION="$(awk -v h="## [$BASE]" 'index($0, h) == 1 { f = 1; print; next } /^## / { f = 0 } f' CHANGELOG.md)"
[ -n "$SECTION" ] || fail "CHANGELOG.md has no ## [$BASE] section"

cat <<EOF
$SECTION

## The image

\`ghcr.io/atgplatforms/amberwall@$DIGEST\`

Verify it:

~~~sh
cosign verify \\
  --certificate-identity-regexp "^${IDENTITY//./\\.}$" \\
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \\
  "ghcr.io/atgplatforms/amberwall@$DIGEST"
~~~
EOF
