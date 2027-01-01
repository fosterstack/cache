#!/usr/bin/env bash
# Checks every signature Sign made (release-signed/) before the Release job logs in to a registry or pushes anything. A
# file is good only when cosign verifies its bundle, with its Rekor entry, under build/keys/release.rsa.pub (offline). A
# bad or missing signature stops the run with exit 1 and names the file. It changes nothing and needs no credential.
set -euo pipefail
. bin/release-common.sh
signed=release-signed
[ -d "$signed" ] && [ ! -L "$signed" ] || die "$signed (Sign's signatures) is missing or not a directory"
prod=$(jq -r '."image-production" // empty' witness-build/digests.json)
fips=$(jq -r '."image-fips" // empty' witness-build/digests.json)
is_digest "$prod" && is_digest "$fips" || die "an attested image digest is missing or malformed"
# check_signed FILE BUNDLE
check_signed() {
  [ -f "$1" ] && [ ! -L "$1" ] && [ -f "$2" ] && [ ! -L "$2" ] ||
    die "$1 or its bundle $2 is missing or not a regular file"
  cosign verify-blob --key "$pub" --trusted-root "$trusted_root" --bundle "$2" "$1" ||
    die "$2 is not the signature of $1 with its Rekor entry"
}
for f in "$signed"/release-evidence/*.json; do
  check_signed "$f" "$f.bundle"
done
check_signed "$signed/checksums.txt" "$signed/checksums.txt.bundle"
check_signed "$signed/release-metadata/release-files.sha256" "$signed/release-metadata/release-files.sha256.bundle"
for v in production fips; do for a in amd64 arm64; do
  check_signed "images/$v-sbom/$a.spdx.json" "$signed/release-evidence/$v-$a.sbom.json.bundle"
done; done
for f in fscache-modules fscache-modules-fips; do
  check_signed "apks/ubuntu-24.04/$f.spdx.json" "$signed/release-evidence/$f.spdx.json.bundle"
done
for f in production fips; do
  check_signed "images/$f.full.lock.json" "$signed/release-evidence/$f.full.lock.json.bundle"
done
check_signed policy.json "$signed/release-evidence/release-policy.bundle"
# an image payload names its registry's repository and this digest
for host in ghcr.io docker.io; do
  for pair in "production:$prod" "fips:$fips"; do
    v="${pair%%:*}"; d="${pair#*:}"; p="$signed/images/$host/$v.payload"
    check_signed "$p" "$signed/images/$host/$v.bundle"
    jq -e --arg d "$d" --arg r "$host/$repo" \
      '.critical.image."docker-manifest-digest" == $d and .critical.identity."docker-reference" == $r' "$p" \
      > /dev/null || die "$p does not name $host/$repo@$d"
  done
done
