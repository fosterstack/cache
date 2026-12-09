#!/usr/bin/env bash
# Release, compare job (REQ-REL-017-AC9): the image Build made must be the candidate CI built and the personas
# tested, bit for bit.
#   bin/release-candidate-compare.sh CANDIDATE.json DIGESTS.json IMAGES_DIR
# IMAGES_DIR holds one OCI layout per variant, production/ and fips/. Only when image-production and image-fips of
# Build's digests.json equal production and fips of the candidate.json that bin/release-tag-verify.sh wrote, each
# layout is pushed to the private candidate registry by its digest, with no tag of its own (so the candidate's tag
# never moves), and the digest is read back. Sign and publish copies from there.
# Exit 0, or exit 1 and one stderr line "release-candidate-compare: <what>" for each variant that differs or fails.
set -euo pipefail
fail() { echo "release-candidate-compare: $*" >&2; failed=1; }
[ $# = 3 ] || { echo "release-candidate-compare: usage: CANDIDATE.json DIGESTS.json IMAGES_DIR" >&2; exit 1; }
registry=ghcr.io/fosterstack/cache-candidates
# accepts: sha256:<64 lowercase hex>; refuses: sha256:ABC..., sha1:..., an empty string
rx='^sha256:[0-9a-f]{64}$'
failed=0
read_digest() { jq -er --arg k "$2" '.[$k] | strings' "$1" 2> /dev/null || true; }
for f in "$1" "$2"; do
  [ -f "$f" ] && jq -e . "$f" > /dev/null 2>&1 ||
    { echo "release-candidate-compare: $f is not a readable JSON file" >&2; exit 1; }
done
for variant in production fips; do
  build=$(read_digest "$2" "image-$variant")
  candidate=$(read_digest "$1" "$variant")
  if [[ ! "$build" =~ $rx || ! "$candidate" =~ $rx || "$build" != "$candidate" ]]; then
    fail "$variant differs: build $build, candidate $candidate"
  fi
done
[ "$failed" = 0 ] || exit 1
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
for variant in production fips; do
  digest=$(read_digest "$1" "$variant")
  if ! skopeo copy --all --preserve-digests "oci:$3/$variant" "docker://$registry@$digest"; then
    fail "cannot push $variant to the candidate registry"
    continue
  fi
  # containers/image v5.26.2 (skopeo 1.13.3) sends the top manifest to the digest in the destination name without
  # comparing them: only a registry that checks would refuse a layout that is not the candidate, so read it back.
  skopeo inspect --raw "docker://$registry@$digest" > "$scratch/manifest" ||
    { fail "cannot read $variant back"; continue; }
  back=$(skopeo manifest-digest "$scratch/manifest")
  [ "$back" = "$digest" ] || fail "$variant read back $back, candidate $digest"
done
exit "$failed"
