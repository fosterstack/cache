#!/usr/bin/env bash
# proves: REQ-REL-017-AC19, REQ-REL-017-AC21
# Publish's sign-and-publish job holds many files with a Rekor entry; bin/release-stage.sh must carry every one of them
# into release-upload/ byte for byte under a name ending .rekor.json or .bundle (provenance.bundle.json is Sign's own
# fixed name), name the image files per registry and variant, stop on a missing one, and leave the gate satisfied.
# It runs the working copy's scripts offline on small fake files; bind-archives is stubbed, it is not under test.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
src=$PWD
tmp=$(mktemp -d)
trap '[ -d "$tmp" ] && rm -rf -- "$tmp"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
failed=0
check() { # check NAME STATUS
  if [ "$2" = 0 ]; then echo "PASS: $1"; else echo "FAIL: $1 ($3)"; failed=1; fi
}

# mk PATH...: a file whose bytes are its own path, so no two files of the fixture are alike
mk() { local f; for f in "$@"; do mkdir -p "$(dirname "$f")"; printf '%s\n' "$f" > "$f"; done; }

# the layout of Publish's sign-and-publish job at the moment release-stage.sh runs
mkfixture() { # mkfixture DIR
  local d=$1 r v a arch f
  mkdir -p "$d/bin"
  cp "$src/bin/release-stage.sh" "$src/bin/release-gate.py" "$src/bin/tag-notes.py" "$d/bin/"
  printf 'import sys\n' > "$d/bin/release-metadata.py"   # bind-archives does nothing here
  git -C "$d" init -q
  cd "$d"
  mk witness-build/build-collection.json witness-build/build-collection.rekor.json witness-build/digests.json \
     witness-build/items.json witness-scanners/scanners-collection.json witness-scanners/scanners-collection.rekor.json \
     provenance/provenance.json provenance/provenance.rekor.json provenance/provenance.bundle.json \
     signed/witness-apk-ubuntu-24.04/apk-collection.json signed/witness-apk-ubuntu-24.04/apk-collection.rekor.json \
     signed/witness-apk-ubuntu-24.04-arm/apk-collection.json signed/witness-apk-ubuntu-24.04-arm/apk-collection.rekor.json \
     policy.json .github/policy/release-key-manifest.json .github/policy/release-key-manifest.sig \
     apks/ubuntu-24.04/fscache-modules.spdx.json apks/ubuntu-24.04/fscache-modules-fips.spdx.json
  for v in production fips; do mk images/$v.full.lock.json images/$v-sbom/amd64.spdx.json images/$v-sbom/arm64.spdx.json; done
  # dist and what release-signatures.sh signed over it
  for a in amd64 arm64; do mk dist/fosterstack-cache_0.5.1_linux_$a.tar.gz dist/fosterstack-cache_0.5.1_darwin_$a.tar.gz; done
  mkdir -p release-signed/release-evidence release-signed/release-metadata
  (cd dist && sha256sum -- *.tar.gz) > release-signed/checksums.txt
  mk release-signed/checksums.txt.bundle release-signed/release-metadata/release-files.sha256.bundle
  mk release-signed/release-evidence/vendor-evidence.json release-signed/release-evidence/vendor-evidence.json.bundle \
     release-signed/release-evidence/dependency-list.json release-signed/release-evidence/dependency-list.json.bundle
  for f in production-amd64.sbom.json production-arm64.sbom.json fips-amd64.sbom.json fips-arm64.sbom.json \
           fscache-modules.spdx.json fscache-modules-fips.spdx.json \
           production.full.lock.json fips.full.lock.json; do mk "release-signed/release-evidence/$f.bundle"; done
  mk release-signed/release-evidence/release-policy.bundle
  for f in release-manifest.json fosterstack-cache.openvex.json fosterstack-cache-v0.5.1.csaf.json \
           fosterstack-cache-v0.5.1.inspector-filters.json; do mk "release-signed/release-metadata/$f"; done
  (cd release-signed/release-metadata && sha256sum -- release-manifest.json fosterstack-cache.openvex.json \
     fosterstack-cache-v0.5.1.csaf.json fosterstack-cache-v0.5.1.inspector-filters.json) > release-signed/release-metadata/release-files.sha256
  for r in ghcr.io docker.io; do for v in production fips; do
    mk "release-signed/images/$r/$v.payload" "release-signed/images/$r/$v.bundle" \
       "release-signed/images/$r/$v.attestation.bundle"
  done; done
  for arch in x86_64:amd64 aarch64:arm64; do
    for f in fscache-1.0-r0.apk fscache-fips-1.0-r0.apk; do
      mk "release-signed/apks/${arch%%:*}/$f.bundle"
      mk "release-apks/${arch%%:*}/$f"
      cp "release-signed/apks/${arch%%:*}/$f.bundle" "release-apks/${arch%%:*}/"
    done
  done
  # release-sign.sh's copies, where release-stage.sh reads them
  mkdir -p release-evidence release-metadata
  cp release-signed/release-evidence/* release-evidence/
  cp release-signed/checksums.txt dist/checksums.txt
  cp release-signed/checksums.txt.bundle release-signed/release-metadata/release-files.sha256.bundle release-evidence/
  cp release-signed/release-metadata/*.json release-signed/release-metadata/release-files.sha256 release-metadata/
  cd "$src"
}

# stage DIR: the real step in DIR, its exit status
stage() { (cd "$1" && RELEASE_TAG=v0.5.1 bash bin/release-stage.sh > stage.out 2> stage.err) && return 0 || return $?; }

mkfixture "$tmp/base"
cp -a "$tmp/base" "$tmp/run"
rc=0; stage "$tmp/run" || rc=$?
up=$tmp/run/release-upload

check "release-stage.sh exits 0 on the full layout" "$rc" "exit $rc: $(tail -n 3 "$tmp/run/stage.err" 2>/dev/null | tr '\n' ' ')"

# 2: every file of the fixture that holds a Rekor entry, found by name, has an identical twin in release-upload/
missing=""
while IFS= read -r f; do
  want=$(sha256sum < "$tmp/base/$f")
  found=1
  for u in "$up"/*.rekor.json "$up"/*.bundle "$up"/provenance.bundle.json; do
    [ -f "$u" ] && [ "$(sha256sum < "$u")" = "$want" ] && { found=0; break; }
  done
  [ "$found" = 0 ] || missing="$missing $f"
done < <(cd "$tmp/base" && find witness-build witness-scanners provenance signed release-signed \
           \( -name '*.rekor.json' -o -name '*.bundle' -o -name provenance.bundle.json \) -type f | sort)
check "every file holding a Rekor entry is a release asset, byte for byte, named .rekor.json or .bundle" \
  "$([ -z "$missing" ] && echo 0 || echo 1)" "no copy of:$missing"

# 3: the exact names the rule gives
same() { [ -f "$up/$1" ] && cmp -s "$up/$1" "$tmp/base/$2"; } # same ASSET SOURCE
bad=""
for a in amd64:ubuntu-24.04 arm64:ubuntu-24.04-arm; do
  for f in apk-collection.json apk-collection.rekor.json; do
    same "${a%%:*}-$f" "signed/witness-apk-${a#*:}/$f" || bad="$bad ${a%%:*}-$f"
  done
done
for r in ghcr.io docker.io; do for v in production fips; do
  same "$r-$v.payload.json" "release-signed/images/$r/$v.payload" || bad="$bad $r-$v.payload.json"
  same "$r-$v.payload.json.bundle" "release-signed/images/$r/$v.bundle" || bad="$bad $r-$v.payload.json.bundle"
  same "$r-$v.attestation.bundle" "release-signed/images/$r/$v.attestation.bundle" || bad="$bad $r-$v.attestation.bundle"
done; done
check "the apk collections, image payloads, image signatures and attestations are staged under the rule's names" \
  "$([ -z "$bad" ] && echo 0 || echo 1)" "absent or different:$bad"

# 3b: one SBOM per variant and chip, beside its bundle; apko's index SBOM is not published
bad=""
for v in production fips; do for a in amd64 arm64; do
  same "$v-$a.sbom.json" "images/$v-sbom/$a.spdx.json" || bad="$bad $v-$a.sbom.json"
  same "$v-$a.sbom.json.bundle" "release-signed/release-evidence/$v-$a.sbom.json.bundle" || bad="$bad $v-$a.sbom.json.bundle"
done; done
check "each variant's per-chip SBOM and its bundle are staged under the rule's names" \
  "$([ -z "$bad" ] && echo 0 || echo 1)" "absent or different:$bad"
bad=""
for f in production.sbom.json fips.sbom.json production.sbom.json.bundle fips.sbom.json.bundle; do
  [ ! -e "$up/$f" ] || bad="$bad $f"
done
check "no index SBOM is staged" "$([ -z "$bad" ] && echo 0 || echo 1)" "present:$bad"

# 4: the gate accepts the staged directory, run here on its own as well
grc=0
if [ -d "$up" ]; then (cd "$tmp/run" && python3 -I -B bin/release-gate.py --dir release-upload > gate.out 2> gate.err) || grc=$?
else grc=1; fi
check "bin/release-gate.py accepts the staged directory" "$grc" "exit $grc: $(cat "$tmp/run/gate.err" 2>/dev/null | head -n 2 | tr '\n' ' ')"

# 5: a missing Rekor-entry file stops the step
refuses() { # refuses NAME FILE...: the step exits non-zero once these are removed from a fresh copy
  local name=$1 d="$tmp/case-$RANDOM" r=0; shift
  cp -a "$tmp/base" "$d"
  (cd "$d" && rm -f -- "$@")
  stage "$d" || r=$?
  check "$name" "$([ "$r" != 0 ] && echo 0 || echo 1)" "the step exited 0"
  rm -rf -- "$d"
}
refuses "a missing apk collection entries file stops the step" signed/witness-apk-ubuntu-24.04/apk-collection.rekor.json
refuses "a missing image signature bundle stops the step" release-signed/images/ghcr.io/production.bundle
refuses "a missing release manifest attestation bundle stops the step" \
  release-signed/images/docker.io/fips.attestation.bundle
refuses "a missing per-chip SBOM stops the step" images/fips-sbom/arm64.spdx.json

# 6: the inventory refuses a stray json file beside an apk collection
d="$tmp/stray"; r=0
cp -a "$tmp/base" "$d"; printf '{}\n' > "$d/signed/witness-apk-ubuntu-24.04/extra.json"
stage "$d" || r=$?
check "a stray json file in an apk collection directory stops the step" "$([ "$r" != 0 ] && echo 0 || echo 1)" \
  "the step exited 0"

exit "$failed"
