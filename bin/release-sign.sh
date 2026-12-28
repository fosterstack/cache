#!/usr/bin/env bash
# Release, fourth witnessed step: pushes the signatures made earlier in this job and holds no key. Every file in
# release-signed/ is first checked by bin/release-sign-verify.sh (cosign, offline); a signature with no Rekor
# entry, or one that is not this signature's, stops the step and names the file. Signatures go by digest to both
# registries; the release manifest stays attached to each public digest as an OCI referrer: GHCR is required, Docker
# Hub is best-effort with a loud warning. The earlier stages' Witness records are extra evidence, not signed again.
set -euo pipefail
for name in DOCKERHUB_USERNAME DOCKERHUB_TOKEN GH_TOKEN; do
  printenv "$name" > /dev/null || { echo "release-sign: $name is unset" >&2; exit 2; }
done
. bin/release-common.sh
signed=release-signed
bash bin/release-sign-verify.sh
prod=$(jq -r '."image-production" // empty' witness-build/digests.json)
fips=$(jq -r '."image-fips" // empty' witness-build/digests.json)
# the blobs signed earlier in this job, checked by bin/release-sign-verify.sh: placed where release-stage reads them
mkdir -p release-evidence release-metadata
for f in "$signed"/release-evidence/*.json; do
  cp "$f" "$f.bundle" release-evidence/
done
cp "$signed/checksums.txt" dist/checksums.txt
cp "$signed/checksums.txt.bundle" release-evidence/checksums.txt.bundle
cp "$signed"/release-metadata/*.json "$signed"/release-metadata/release-files.sha256 release-metadata/
cp "$signed/release-metadata/release-files.sha256.bundle" release-evidence/release-files.sha256.bundle
for b in production-amd64.sbom.json production-arm64.sbom.json fips-amd64.sbom.json fips-arm64.sbom.json \
    fscache-modules.spdx.json fscache-modules-fips.spdx.json production.full.lock.json fips.full.lock.json; do
  cp "$signed/release-evidence/$b.bundle" release-evidence/
done
cp "$signed/release-evidence/release-policy.bundle" release-evidence/
# The logins live in a private DOCKER_CONFIG of this step, removed when it ends.
DOCKER_CONFIG=$(mktemp -d)
export DOCKER_CONFIG
trap 'rm -rf "$DOCKER_CONFIG"' EXIT
cosign login ghcr.io -u "$GITHUB_ACTOR" --password-stdin <<< "$GH_TOKEN"
cosign login docker.io -u "$DOCKERHUB_USERNAME" --password-stdin <<< "$DOCKERHUB_TOKEN"
for host in ghcr.io docker.io; do
  for pair in "production:$prod" "fips:$fips"; do
    v="${pair%%:*}"; d="${pair#*:}"; ref="$host/$repo@$d"
    cosign attach signature --payload "$signed/images/$host/$v.payload" --signature "release-attach/$host/$v.sig" \
      --rekor-response "release-attach/$host/$v.rekor.json" "$ref"
    cosign verify --key "$pub" --new-bundle-format=false "$ref" > /dev/null ||
      die "cosign verify --key does not pass on the signature attached to $ref"
  done
done
# attach_manifest BUNDLE REF@DIGEST, checked as the guide checks it
attach_manifest() {
  cosign attach signature --payload "$1" "$2" &&
    cosign verify-attestation --key "$pub" \
      --type https://fosterstack.com/attestations/release-manifest/v1 "$2" > /dev/null
}
# the release manifest, attached to each public digest: the attestation made earlier in this job
for host in ghcr.io docker.io; do
  for pair in "production:$prod" "fips:$fips"; do
    v="${pair%%:*}"; d="${pair#*:}"; ref="$host/$repo@$d"
    att="$signed/images/$host/$v.attestation.bundle"
    jq -e --arg d "${d#sha256:}" --slurpfile m release-metadata/release-manifest.json \
        '(.dsseEnvelope.payload | @base64d | fromjson) as $s
        | $s.subject[0].digest.sha256 == $d and $s.predicate == $m[0]' \
        "$att" > /dev/null || die "$att is not the attestation of release-manifest.json for $ref"
    if [ "$host" = ghcr.io ]; then
      attach_manifest "$att" "$ref" || die "the manifest referrer on $ref does not verify"
    else
      attach_manifest "$att" "$ref" ||
        echo "::warning::could not attach the manifest referrer on $ref: the GHCR referrer is authoritative"
    fi
  done
done
