#!/usr/bin/env bash
# Release signatures: the sign-and-publish job's first signing step. From Build's verified outputs it makes everything a
# customer verifies and signs each with the release key through cosign, with a Rekor entry (a fresh token per call).
# The blobs are made here, once, and pinned by release-files.sha256.
# Output, release-signed/, read by the later steps of the same job:
#   checksums.txt, release-evidence/*, release-metadata/*   the blobs and their <file>.bundle (SBOMs, locks: bundle)
#   images/<host>/<variant>.payload, .bundle                the image digest's simple-signing payload and signature
#   images/<host>/<variant>.attestation.bundle              the release manifest attestation (a DSSE bundle)
#   apks/<arch>/<apk>.bundle                                the signature of each apk's control stream
# Exit codes: 0 all signed | 1 a signing step or an input check failed | 2 refused: an unset name.
set -euo pipefail
for name in RUNNER_TEMP RELEASE_TAG RELEASE_COMMIT RELEASE_REF GITHUB_SERVER_URL GITHUB_REPOSITORY \
  GITHUB_RUN_ID GITHUB_RUN_ATTEMPT GITHUB_WORKFLOW_REF; do
  printenv "$name" > /dev/null || { echo "release-signatures: $name is unset" >&2; exit 2; }
done
# the release policy of this tag, made as release-verify makes it for Release: signed below, checked by Release
python3 -I -B bin/chain-verify.py policy make --template .github/policy/release-policy.template.json \
  --tag "$RELEASE_TAG" --ref "$RELEASE_REF" --out policy.json
. bin/release-common.sh
out=release-signed
rm -rf "$out" release-attach
mkdir -p "$out/release-evidence" "$out/release-metadata" "$out/images" "$out/apks"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
# sign_file FILE BUNDLE
sign_file() { bash bin/with-aws-token.sh sign-blob --bundle "$2" "$1"; }
# checksums.txt has no other producer; the archives in dist are bound to digests.json
python3 -I -B bin/release-metadata.py checksums --version "${RELEASE_TAG#v}" --digests witness-build/digests.json \
  --dist dist --out "$out/checksums.txt"
prod=$(jq -r '."image-production" // empty' witness-build/digests.json)
fips=$(jq -r '."image-fips" // empty' witness-build/digests.json)
is_digest "$prod" && is_digest "$fips" || die "an attested image digest is missing or malformed"
# the dependency list is the checkout's own file, the govulncheck stream is the scanners record's product, and the
# date is the released commit's committer date, never a clock
gv=check-results/govulncheck.json
[ -f "$gv" ] && [ ! -L "$gv" ] && [ -s "$gv" ] || die "$gv (the govulncheck stream) is missing, empty or not a file"
[ -f dependency-provenance.json ] && [ ! -L dependency-provenance.json ] && [ -s dependency-provenance.json ] ||
  die "dependency-provenance.json of the tag's checkout is missing, empty or not a regular file"
date=$(git log -1 --format=%ct "$RELEASE_COMMIT")
is_digits "$date" || die "the commit date of $RELEASE_COMMIT is not epoch seconds: $date"
python3 -I -B bin/vendor-provenance.py evidence --out "$out/release-evidence" --provenance dependency-provenance.json \
    --govulncheck "$gv" --date "$date"
# the dependency list is signed and shipped as dependency-list.json: a call naming provenance is a provenance signer
cp dependency-provenance.json "$out/release-evidence/dependency-list.json"
python3 -I -B bin/release-metadata.py images --digests witness-build/digests.json --images-dir images --items \
    witness-build/items.json --out "$out/release-metadata/vex-images.json"
cp .vex/fosterstack-cache.openvex.json "$out/release-metadata/"
python3 -I -B bin/vex-forms.py --openvex .vex/fosterstack-cache.openvex.json \
  --images "$out/release-metadata/vex-images.json" --version "$RELEASE_TAG" --out-dir "$out/release-metadata"
baseline=$(python3 -I -B bin/release-metadata.py baseline --tag "$RELEASE_TAG")
tag_object=$(git cat-file tag "$RELEASE_TAG" 2> /dev/null) || tag_object=""
reason=$tag_object$'\n\n'
reason=${reason#*$'\n\n'}
reason=${reason%%$'\n'*}
[[ $reason == *[![:space:]]* ]] ||
  die "the release tag $RELEASE_TAG has no annotated message to take the manifest's reason from"
published_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
ci_url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT"
python3 -I -B bin/release-metadata.py manifest --digests witness-build/digests.json --images-dir images \
  --items witness-build/items.json --modules-dir apks/ubuntu-24.04 --vex-dir "$out/release-metadata" \
  --baseline-version "$baseline" --repo-root . --version "$RELEASE_TAG" --commit "$RELEASE_COMMIT" \
  --ci-url "$ci_url" --workflow "$GITHUB_WORKFLOW_REF" --published-at "$published_at" --reason "$reason" \
  --out "$out/release-metadata/release-manifest.json"
python3 -I -B bin/release-metadata.py list --version "$RELEASE_TAG" --dir "$out/release-metadata" \
  --out "$out/release-metadata/release-files.sha256"
# the images: per registry and variant, the payload of the digest and its signature; the manifest stays attached
for host in ghcr.io docker.io; do
  mkdir -p "$out/images/$host" "release-attach/$host"
  for pair in "production:$prod" "fips:$fips"; do
    v="${pair%%:*}"; d="${pair#*:}"
    jq -cj -n --arg ref "$host/$repo" --arg d "$d" \
      '{critical: {identity: {"docker-reference": $ref}, image: {"docker-manifest-digest": $d},
                   type: "cosign container image signature"}, optional: null}' > "$out/images/$host/$v.payload"
    sign_file "$out/images/$host/$v.payload" "$out/images/$host/$v.bundle"
    # the same signature a second time: cosign attach takes only the old form, and Rekor answers with the one entry
    bash bin/with-aws-token.sh sign-blob --new-bundle-format=false --bundle "release-attach/$host/$v.rekor.json" \
      --output-signature "release-attach/$host/$v.sig" "$out/images/$host/$v.payload"
    jq -cj -n --arg ref "$host/$repo" --arg d "${d#sha256:}" \
      --slurpfile m "$out/release-metadata/release-manifest.json" \
      '{_type: "https://in-toto.io/Statement/v0.1",
        predicateType: "https://fosterstack.com/attestations/release-manifest/v1",
        subject: [{name: $ref, digest: {sha256: $d}}], predicate: $m[0]}' > "$scratch/$host-$v.statement"
    bash bin/with-aws-token.sh attest-blob --statement "$scratch/$host-$v.statement" \
      --bundle "$out/images/$host/$v.attestation.bundle"
  done
done
# the blobs: the SBOMs, lock files and policy are Build's and stay where Release has them; the rest were made above
for v in production fips; do for a in amd64 arm64; do
  sign_file "images/$v-sbom/$a.spdx.json" "$out/release-evidence/$v-$a.sbom.json.bundle"
done; done
sign_file apks/ubuntu-24.04/fscache-modules.spdx.json "$out/release-evidence/fscache-modules.spdx.json.bundle"
sign_file apks/ubuntu-24.04/fscache-modules-fips.spdx.json "$out/release-evidence/fscache-modules-fips.spdx.json.bundle"
sign_file images/production.full.lock.json "$out/release-evidence/production.full.lock.json.bundle"
sign_file images/fips.full.lock.json "$out/release-evidence/fips.full.lock.json.bundle"
sign_file policy.json "$out/release-evidence/release-policy.bundle"
for f in vendor-evidence.json dependency-list.json; do sign_file "$out/release-evidence/$f" \
    "$out/release-evidence/$f.bundle"; done
sign_file "$out/checksums.txt" "$out/checksums.txt.bundle"
sign_file "$out/release-metadata/release-files.sha256" "$out/release-metadata/release-files.sha256.bundle"
# the apks: all four are checked against the digests Build attested before any is signed
sel=()
for row in "${APKS[@]}"; do
  f=$(attested_apk apks "$row")
  sel+=("$f")
done
i=0
for f in "${sel[@]}"; do
  arch=$(basename "$(dirname "$f")")
  mkdir -p "$out/apks/$arch"
  # apk-tool refuses an OUT that exists, so each apk gets its own control file
  i=$((i + 1))
  python3 -I -B bin/apk-tool.py control "$f" "$scratch/control-$i.gz"
  sign_file "$scratch/control-$i.gz" "$out/apks/$arch/$(basename "$f").bundle"
done
