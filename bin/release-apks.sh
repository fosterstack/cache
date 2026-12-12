#!/usr/bin/env bash
# Release, second witnessed step: each of the four apks Build made (standard and fips, amd64 and arm64) must have the
# digest Build attested before it is signed. The signatures are Sign's, in release-signed/apks; this step holds no key.
# Each signed apk is copied to release-apks/<arch>/ with its Rekor bundle <apk>.bundle beside it.
set -euo pipefail
shopt -s nullglob
runners="ubuntu-24.04:x86_64:amd64 ubuntu-24.04-arm:aarch64:arm64"
variants="standard fips"
pattern() {
  case "$1" in
    standard) printf %s 'fscache-[0-9]*-r0.apk' ;;
    fips) printf %s 'fscache-fips-*-r0.apk' ;;
  esac
}
rm -rf release-apks release-apks-build
for row in $runners; do
  runner="${row%%:*}"
  rest="${row#*:}"
  arch="${rest%%:*}"
  short="${rest#*:}"
  for variant in $variants; do
    pat=$(pattern "$variant")
    key="apk-$variant-$short"
    want=$(jq -r --arg k "$key" '.[$k] // empty' witness-build/digests.json)
    if [ -z "$want" ]; then echo "release-apks: the attested digest $key is missing" >&2; exit 1; fi
    files=("apks/$runner/$arch"/$pat)
    if [ "${#files[@]}" = 0 ]; then echo "release-apks: no apk found for $variant $arch" >&2; exit 1; fi
    if [ "${#files[@]}" != 1 ]; then
      echo "release-apks: ${#files[@]} $variant apks for $arch, Build attested exactly one" >&2
      exit 1
    fi
    got=$(python3 -I -B bin/apk-tool.py digest "${files[0]}")
    if [ "$got" != "$want" ]; then
      echo "release-apks: ${files[0]} differs from the digest Build attested for $key ($got, attested $want)" >&2
      exit 1
    fi
    mkdir -p "release-apks-build/$arch"
    cp "${files[0]}" "release-apks-build/$arch/"
  done
done
bash bin/release-sign-apks.sh --build-dir release-apks-build --signatures release-signed/apks
for row in $runners; do
  runner="${row%%:*}"
  rest="${row#*:}"
  arch="${rest%%:*}"
  short="${rest#*:}"
  for variant in $variants; do
    pat=$(pattern "$variant")
    for f in release-apks-build/$arch/$pat; do
      signer=$(python3 -I -B bin/apk-tool.py signer "$f")
      if [ "$signer" != release.rsa.pub ]; then
        echo "release-apks: $f is not signed by the release key (signer: $signer)" >&2
        exit 1
      fi
      got=$(python3 -I -B bin/apk-tool.py digest "$f")
      want=$(jq -r --arg k "apk-$variant-$short" '.[$k]' witness-build/digests.json)
      if [ "$got" != "$want" ]; then
        echo "release-apks: $f differs from the attested digest after signing ($got, attested $want)" >&2
        exit 1
      fi
      [ -f "$f.bundle" ] && [ ! -L "$f.bundle" ] || {
        echo "release-apks: $f has no Rekor bundle beside it after signing" >&2
        exit 1
      }
      mkdir -p "release-apks/$arch"
      cp "$f" "$f.bundle" "release-apks/$arch/"
    done
  done
done
