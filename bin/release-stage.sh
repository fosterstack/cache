#!/usr/bin/env bash
# Release, its own step before release-assets: gathers the evidence the GitHub release will carry in release-upload/.
# It holds no credential and uploads nothing. The apks of the two architectures, and the SBOMs and lock files of the
# two images, have the same file names, so each is staged under its architecture's or variant's name.
set -euo pipefail
shopt -s nullglob
rel="$RELEASE_TAG"
python3 -I -B bin/release-metadata.py bind-archives --version "${rel#v}" --digests witness-build/digests.json \
  --dist dist
rm -rf release-upload release-notes.txt
mkdir release-upload
# The notes of the GitHub release, written outside release-upload/ (the gate refuses a stray file there) for
# release-assets, which reads no tag: a generated patch tag carries its notes (exit 0), any other tag keeps the
# fixed evidence text (exit 1), and any other exit fails the step before anything is created or uploaded.
status=0 hotfix_tag=0
git cat-file tag "$rel" 2>/dev/null | python3 -I -B bin/tag-notes.py tag-notes > release-notes.txt || status=$?
case $status in
  0) hotfix_tag=1 ;;
  1) printf '%s\n' "Evidence: see docs/verify-release.md for the verification commands of this release." "" \
       "- [README](https://github.com/fosterstack/cache/blob/$rel/README.md)" \
       "- [Docs](https://github.com/fosterstack/cache/tree/$rel/docs)" > release-notes.txt ;;
  *) rm -f release-notes.txt; echo "release-stage: the notes of $rel are refused" >&2; exit 1 ;;
esac
# Everything attached comes from an explicit inventory, and a release name has exactly one origin: a
# second file under a name already staged, or a file in a record directory that is not named below, stops the step
# before anything is gathered.
stage() { # stage SRC NAME
  [ -f "$1" ] && [ ! -L "$1" ] || { echo "release-stage: $1 is not a regular file" >&2; exit 1; }
  [ ! -e "release-upload/$2" ] || {
    echo "release-stage: $1 would replace $2, which an earlier file already staged: a release name has one origin" >&2
    exit 1
  }
  cp "$1" "release-upload/$2"
}
only() { # only DIR NAME...: DIR holds no json file besides these
  local dir="$1" f n ok; shift
  for f in "$dir"/*.json; do
    ok=0; for n in "$@"; do [ "${f##*/}" = "$n" ] && ok=1; done
    [ "$ok" = 1 ] || { echo "release-stage: $f is not in the inventory of $dir ($*)" >&2; exit 1; }
  done
}
for f in release-apks/*/*.apk; do
  arch="${f#release-apks/}"
  arch="${arch%%/*}"
  case "$arch" in
    x86_64) short=amd64 ;;
    aarch64) short=arm64 ;;
    *) echo "release-stage: the apk architecture $arch is not in the table" >&2; exit 1 ;;
  esac
  stage "$f" "$short-${f##*/}"
  stage "$f.bundle" "$short-${f##*/}.bundle"   # the apk's Rekor bundle sits beside it (Oct 29 rule 1)
done
for v in production fips; do
  for kind in "$v.full.lock.json:images/$v.full.lock.json" "$v.sbom.json:images/$v-sbom/sbom.json"; do
    stage "${kind#*:}" "${kind%%:*}"
  done
done
for f in fscache-modules.spdx.json fscache-modules-fips.spdx.json; do stage "apks/ubuntu-24.04/$f" "$f"; done
only witness-build build-collection.json build-collection.rekor.json digests.json items.json
only provenance provenance.json provenance.rekor.json provenance.bundle.json
only witness-scanners scanners-collection.json scanners-collection.rekor.json
for f in dist/*.txt; do
  [ "${f##*/}" = checksums.txt ] || {
    echo "release-stage: $f is not in the inventory of dist (the four archives and checksums.txt)" >&2; exit 1
  }
done
for f in release-key-manifest.json release-key-manifest.sig; do stage ".github/policy/$f" "$f"; done
for f in dist/*.tar.gz dist/checksums.txt release-evidence/*.bundle release-evidence/*.json \
         release-metadata/release-manifest.json release-metadata/fosterstack-cache*.json \
         release-metadata/release-files.sha256 policy.json \
         witness-build/build-collection.json witness-build/build-collection.rekor.json \
         witness-build/digests.json witness-build/items.json \
         provenance/provenance.json provenance/provenance.rekor.json provenance/provenance.bundle.json; do
  stage "$f" "${f##*/}"
done
for f in scanners-collection.json scanners-collection.rekor.json; do stage "witness-scanners/$f" "$f"; done
# The Rekor entries of the signatures no asset carries (the images' signatures and attestations, the apk Witness
# records, a hotfix tag), written as one entries file, which the Rekor watcher reads beside provenance.rekor.json.
entry_files=()
for host in ghcr.io docker.io; do
  for v in production fips; do
    for b in "$v.bundle" "$v.attestation.bundle"; do
      f="release-signed/images/$host/$b"
      jq -e '.verificationMaterial.tlogEntries | select(type == "array" and length == 1)' "$f" > /dev/null 2>&1 ||
        { echo "release-stage: $f is missing or has not exactly one Rekor entry" >&2; exit 1; }
      entry_files+=("$f")
    done
  done
done
apk_records=(signed/witness-apk-ubuntu-24.04/apk-collection.rekor.json
  signed/witness-apk-ubuntu-24.04-arm/apk-collection.rekor.json)
for f in "${apk_records[@]}"; do
  jq -e '.entries | select(type == "array" and length > 0)' "$f" > /dev/null 2>&1 ||
    { echo "release-stage: $f is missing or has no Rekor entries" >&2; exit 1; }
done
# a generated patch tag was signed in this run or an earlier try of it; a retry has no bundle, and the entry is not lost silently
if [ "$hotfix_tag" = 1 ] && [ ! -e tag-work/tag.bundle ]; then
  echo "release-stage: tag-work/tag.bundle is missing: the hotfix tag's Rekor entry cannot be carried" >&2; exit 1
fi
if [ -e tag-work/tag.bundle ]; then
  jq -e '.verificationMaterial.tlogEntries | select(type == "array" and length == 1)' tag-work/tag.bundle \
    > /dev/null 2>&1 || { echo "release-stage: tag-work/tag.bundle has not exactly one Rekor entry" >&2; exit 1; }
  entry_files+=(tag-work/tag.bundle)
fi
{
  for f in "${entry_files[@]}"; do jq -c '.verificationMaterial.tlogEntries[]' "$f"; done
  for f in "${apk_records[@]}"; do jq -c '.entries[]' "$f"; done
} | jq -cs '{entries: .}' > release-upload/signatures.rekor.json
python3 -I -B bin/release-gate.py --dir release-upload
