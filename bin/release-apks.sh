#!/usr/bin/env bash
# Release, second witnessed step: each of the four apks Build made (standard and fips, amd64 and arm64) must have the
# digest Build attested before it is signed. The signatures are Sign's, in release-signed/apks; this step holds no key.
# Each signed apk is copied to release-apks/<arch>/ with its Rekor bundle <apk>.bundle beside it.
set -euo pipefail
. bin/release-common.sh
rm -rf release-apks release-apks-build
built=()
for row in "${APKS[@]}"; do
  IFS=: read -r _ arch _ _ <<< "$row"
  f=$(attested_apk apks "$row")
  mkdir -p "release-apks-build/$arch"
  cp "$f" "release-apks-build/$arch/"
  built+=("$row:release-apks-build/$arch/${f##*/}")
done
bash bin/release-sign-apks.sh --build-dir release-apks-build --signatures release-signed/apks
for entry in "${built[@]}"; do
  IFS=: read -r _ arch short variant f <<< "$entry"
  signer=$(python3 -I -B bin/apk-tool.py signer "$f")
  [ "$signer" = release.rsa.pub ] || die "$f is not signed by the release key (signer: $signer)"
  python3 -I -B bin/apk-tool.py verify "$f" "$pub" > /dev/null || die "the signature of $f does not verify"
  got=$(python3 -I -B bin/apk-tool.py digest "$f")
  want=$(jq -r --arg k "apk-$variant-$short" '.[$k]' witness-build/digests.json)
  [ "$got" = "$want" ] || die "$f differs from the attested digest after signing ($got, attested $want)"
  [ -f "$f.bundle" ] && [ ! -L "$f.bundle" ] || die "$f has no Rekor bundle beside it after signing"
  mkdir -p "release-apks/$arch"
  cp "$f" "$f.bundle" "release-apks/$arch/"
done
