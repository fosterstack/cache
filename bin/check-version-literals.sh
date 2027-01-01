#!/usr/bin/env bash
# Fails if a public Markdown file contains a concrete version literal: it goes stale at the next release.
# Write ${VER} (resolved at the top of the section), X.Y.Z or :latest. A literal that is correct as written is marked,
# so that the exception shows in the diff:
#   <!-- pinned: historical -->   a fact about the past, true forever
#   <!-- pinned: upstream -->     someone else's version
set -euo pipefail

cd "$(dirname "$0")/.."

shopt -s nullglob
files=(*.md docs/*.md .vex/*.md)

# v?N.N.N, not part of a longer dotted run.
# matches "Use v1.2.3."; refuses "203.0.113.10"
pattern='(^|[^0-9.])v?[0-9]+\.[0-9]+\.[0-9]+([^0-9.]|\.([^0-9]|$)|$)'

blocked=0
for f in "${files[@]}"; do
  [ -f "$f" ] || continue
  while IFS= read -r line; do
    n="${line%%:*}"
    text="${line#*:}"

    case "$text" in *'<!-- pinned:'*) continue ;; esac

    # a URL is an address (a badge path, a namespace URI), not a version claim of ours
    stripped=$(printf '%s' "$text" | sed -E 's|https?://[^[:space:])"'"'"']+||g')
    if ! printf '%s' "$stripped" | grep -qE "$pattern"; then
      continue
    fi

    if [ "$blocked" -eq 0 ]; then
      echo "blocked — concrete version literals in public docs:" >&2
      echo >&2
    fi
    printf '  %s:%s\n      %s\n' "$f" "$n" "$(printf '%s' "$text" | sed 's/^[[:space:]]*//')" >&2
    blocked=1
  done < <(grep -nE "$pattern" "$f" 2>/dev/null || true)
done

if [ "$blocked" -ne 0 ]; then
  cat >&2 <<'MSG'

These go stale at the next release. Use ${VER} (resolved at the top of the
section), X.Y.Z as a placeholder, or :latest.

If the literal is correct as written, mark the line and say which kind:

  <!-- pinned: historical -->   a fact about the past, true forever
  <!-- pinned: upstream -->     someone else's version, not ours

See bin/check-version-literals.sh.
MSG
  exit 1
fi

echo "No unmarked version literals in public docs."
