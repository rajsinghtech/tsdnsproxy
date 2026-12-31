#!/usr/bin/env bash
# Prints the release notes for a version: docs/releases/<version>.md when it
# exists, otherwise that version's section of CHANGELOG.md. Prints nothing
# when neither exists.
set -euo pipefail
version=${1:?usage: release-notes.sh VERSION}
version=${version#v}
if [ -s "docs/releases/${version}.md" ]; then
  cat "docs/releases/${version}.md"
  exit 0
fi
awk -v v="$version" '
  /^## / { if (on) exit; on = ($2 == v); next }
  on { print }
' CHANGELOG.md
