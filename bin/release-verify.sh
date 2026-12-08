#!/usr/bin/env bash
# Release, first witnessed step: makes the release policy for it, and verifies every earlier
# stage's signed record in the order of the release rules. A failure stops the run and the message starts with
# the stage. No credential is bound to this step: it has no environment block and no secret.
set -euo pipefail
# The signed key manifest, its signature and the offline root key must exist before anything else runs (B-F22): the
# later steps hold credentials and publish.
for f in release-key-manifest.json release-key-manifest.sig release-key-root.pub; do \
  [ -f ".github/policy/$f" ] && [ ! -L ".github/policy/$f" ] || \
  { echo "release-verify: .github/policy/$f is missing: the release is refused before any credential step" >&2; \
  exit 1; }; \
done
python3 -I -B bin/chain-verify.py policy make --template .github/policy/release-policy.template.json \
  --tag "$RELEASE_TAG" --ref "$GITHUB_REF" --out policy.json
python3 -I -B bin/chain-verify.py stage-start --stage release --previous build \
  --record witness-build/build-collection.json --digests witness-build/digests.json --policy policy.json
python3 -I -B bin/chain-verify.py bind-items --policy policy.json \
  --record witness-build/build-collection.json --items witness-build/items.json
python3 -I -B bin/chain-verify.py stage-start --stage release --previous sign \
  --record provenance/provenance.json --digests witness-build/digests.json --policy policy.json \
  --rekor-entries provenance/provenance.rekor.json
# The govulncheck stream Sign signs as dependency evidence is a product of the scanners record of the amd64 build.
python3 -I -B bin/chain-verify.py bind-check --policy policy.json \
  --record witness-scanners/scanners-collection.json \
  --file check-results/govulncheck.json --product check-results/govulncheck.json
