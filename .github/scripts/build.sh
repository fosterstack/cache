#!/usr/bin/env bash
# The one build code of CI and of Release: nothing is signed here and no provenance record is made.
#   build.sh apk    one chip: the apks of both variants and the baselayout apk of this chip, with the chip's items
#                   fragment, into out/
#   build.sh image  both chips: the two images and the download archives from apk/ (x86_64/, aarch64/ and the two
#                   fragments), into out/ and dist/, with the digest list digests.json and the item list items.json
# Both read the version from .github/scripts/version.sh and run from the repository root of a GitHub Actions job
# with the archive in archive/ (bin/archive-pull.sh); apk needs Go, melange and host-tools/ on the runner, image
# needs apko.
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] ||
  { echo "build.sh: refusing to run outside GitHub Actions: it makes local tags" >&2; exit 2; }
[ $# -eq 1 ] && { [ "$1" = apk ] || [ "$1" = image ]; } || { echo "usage: build.sh apk|image" >&2; exit 2; }
# The bytes carry x.y.z alone, so Release's build of the same commit matches the candidate; the -g<hash> of
# version.sh is only the candidate's registry tag and git tag (ci.yml)
version=$(bash .github/scripts/version.sh)
version=${version%%-g*}
SOURCE_DATE_EPOCH=$(./bin/build-apk.sh --print-source-date-epoch --source-dir .)
export SOURCE_DATE_EPOCH
case $1 in
  apk)
    arch=$(uname -m)
    # Go stamps the binary from the highest semver tag at HEAD: only the version's own tag may be there
    tag=v$version
    for t in $(git tag --list 'v*' --points-at HEAD); do [ "$t" = "$tag" ] || git tag -d "$t" > /dev/null; done
    git tag --force "$tag" HEAD
    for variant in standard fips; do
      ./bin/build-apk.sh --variant "$variant" --arch "$arch" --version "$version" --source-dir . --repo archive \
        --keyring archive/keys/wolfi-signing.rsa.pub --go-archive archive/go \
        --melange-lock build/locks/melange.lock --out out
      python3 -I bin/build-version-check.py --apk-dir "out/$arch" --variant "$variant" --tag "$tag" \
        --sha "$(git rev-parse HEAD)"
    done
    ./bin/build-baselayout-apk.sh --arch "$arch" --version "$version" --source-dir . --repo archive \
      --keyring archive/keys/wolfi-signing.rsa.pub --melange-lock build/locks/melange.lock --out out
    python3 -I bin/chain-verify.py items-apk --out-dir "out/$arch" --result "out/items-apk-$arch.json" ;;
  image)
    mkdir -p melange-repo keyring
    cp -R apk/x86_64 melange-repo/x86_64
    cp -R apk/aarch64 melange-repo/aarch64
    cp archive/keys/wolfi-signing.rsa.pub build/keys/assembly.rsa.pub keyring/
    FSCACHE_REVISION=$(git rev-parse HEAD)   # the revision label of the images
    export FSCACHE_REVISION
    for variant in production fips; do
      ./bin/assemble-image.sh --variant "$variant" --version "$version" --archive archive --melange-repo melange-repo \
        --keyring-dir keyring --out out
      python3 -I bin/vex-index.py layout --layout "out/$variant" --vex .vex/fosterstack-cache.openvex.json
      python3 -I bin/vex-index.py sidecar --layout "out/$variant" --vex .vex/fosterstack-cache.openvex.json \
        --digest-file "out/$variant.digest"
    done
    python3 -I bin/build-archives.py --melange-repo melange-repo --version "$version" --out dist
    python3 -I bin/chain-verify.py items-merge --fragment apk/items-apk-x86_64.json \
      --fragment apk/items-apk-aarch64.json --images out --archives dist --version "$version" --archive archive \
      --digests digests.json --items items.json ;;
esac
