#!/usr/bin/env bash
# Release, compare job (REQ-REL-017-AC9): the image Build made must be the candidate CI built and the personas tested, bit for bit.
#   bin/release-candidate-compare.sh CANDIDATE.json DIGESTS.json
# Exit 0 only when image-production and image-fips of Build's digests.json equal production and fips of the candidate.json bin/release-tag-verify.sh wrote.
# Otherwise exit 1 and one stderr line per variant: "release-candidate-compare: <variant> differs: build <digest>, candidate <digest>".
set -euo pipefail
[ $# = 2 ] || { echo "release-candidate-compare: usage: release-candidate-compare.sh CANDIDATE.json DIGESTS.json" >&2; exit 1; }
rx='^sha256:[0-9a-f]{64}$'
failed=0
read_digest() { jq -er --arg k "$2" '.[$k] | strings' "$1" 2> /dev/null || true; }
[ -f "$1" ] && jq -e . "$1" > /dev/null 2>&1 || { echo "release-candidate-compare: $1 is not a readable JSON file" >&2; exit 1; }
[ -f "$2" ] && jq -e . "$2" > /dev/null 2>&1 || { echo "release-candidate-compare: $2 is not a readable JSON file" >&2; exit 1; }
for variant in production fips; do
  build=$(read_digest "$2" "image-$variant")
  candidate=$(read_digest "$1" "$variant")
  if [[ ! "$build" =~ $rx || ! "$candidate" =~ $rx || "$build" != "$candidate" ]]; then
    echo "release-candidate-compare: $variant differs: build $build, candidate $candidate" >&2
    failed=1
  fi
done
exit "$failed"
