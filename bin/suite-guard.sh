#!/usr/bin/env bash
# bin/suite-guard.sh files [ROOT]: fails when a tracked test file (bin/*-test.*, test_*, *_test.*, anything under a
# tests/ directory) is zero bytes or only whitespace.
# Why: a script committed as an empty file exits 0, so "rc 0" proved nothing.
set -euo pipefail
[ "${1:-}" = files ] || { echo "usage: suite-guard.sh files [ROOT]" >&2; exit 2; }
root=${2:-.} bad=0
while IFS= read -r -d '' f; do
  case "$f" in
    tests/* | */tests/*) ;;
    *) case "${f##*/}" in test_* | *-test.* | *_test.*) ;; *) continue ;; esac ;;
  esac
  if [ ! -s "$root/$f" ] || [ -z "$(tr -d ' \t\r\n' < "$root/$f" | head -c 1)" ]; then
    echo "suite-guard: $f is a test file with no content (zero bytes or whitespace only)" >&2; bad=1
  fi
done < <(git -C "$root" ls-files -z)
wait "$!"
[ "$bad" = 0 ] || exit 1
echo "suite-guard: every tracked test file has content"
