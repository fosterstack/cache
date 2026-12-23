#!/usr/bin/env bash
# bin/docs-only.sh RANGE: exit 0 when the change RANGE (as git diff takes it) touches README.md, SECURITY.md or files
# under docs/ and nothing else. An empty change does not count. A rename counts as both its old and its new path.
set -euo pipefail
files=$(git diff --name-only --no-renames "$1")
[ -n "$files" ] || exit 1
while IFS= read -r file; do
  case $file in
    README.md|SECURITY.md|docs/*) ;;
    *) exit 1 ;;
  esac
done <<< "$files"
