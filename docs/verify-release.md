# Verify a FosterStack Cache release

Every image and file of a release is signed with the release key.
Each step checks a signature with the release public key and a Rekor entry, not with a workflow identity.

You need cosign and jq. The steps cover both images: production and -fips.
Set these once:

- `<IMAGE_REF>`: the production image by digest, as repository@sha256:digest. The digest is `image-production` in `digests.json` on the release page.
- `<IMAGE_REF_FIPS>`: the -fips image by digest. The digest is `image-fips` in the same file.
- `<TAG>`: the release tag, for example v0.3.0.

## 1. Get the release key

Get `release.rsa.pub` from [Check the release key](verify-key.md).

## 2. Image signatures

Are these exact images signed with the release key?

```sh
# Not run before release: it needs the image in a registry.
cosign verify --key release.rsa.pub <IMAGE_REF>
# Not run before release: it needs the image in a registry.
cosign verify --key release.rsa.pub <IMAGE_REF_FIPS>
```

Pull and run the digest you just verified, not a tag.

## 3. Provenance

Download the files named below from the release page for `<TAG>`.

The provenance records how the images were built. It is signed with the release key.

```sh
cosign verify-blob-attestation --key release.rsa.pub --bundle provenance.bundle.json \
  --type https://slsa.dev/provenance/v1 --check-claims=false
```

## 4. Digests

The provenance names each image by digest. The first command succeeds only if it names your production image. The second lists every digest, to compare with yours. An apk package's digest leaves out the signature inside the package, so it differs from the file's `sha256sum`.

```sh
jq -e --arg ref '<IMAGE_REF>' '.dsseEnvelope.payload | @base64d | fromjson | .predicateType == "https://slsa.dev/provenance/v1" and any(.subject[]; .name == "image-production" and (.digest.sha256 as $d | $ref | endswith("@sha256:" + $d)))' provenance.bundle.json
jq -r '.dsseEnvelope.payload | @base64d | fromjson | (.subject[], .predicate.runDetails.byproducts[]) | .name + " sha256:" + .digest.sha256' provenance.bundle.json
```

## 5. The SBOM and the inputs

Each SBOM (software bill of materials) lists every package in one image for one chip. Each lock lists the packages an image was assembled from. For arm64, put `arm64` in place of `amd64`.

```sh
cosign verify-blob --key release.rsa.pub --bundle production-amd64.sbom.json.bundle production-amd64.sbom.json
cosign verify-blob --key release.rsa.pub --bundle fips-amd64.sbom.json.bundle fips-amd64.sbom.json
cosign verify-blob --key release.rsa.pub --bundle production.full.lock.json.bundle production.full.lock.json
cosign verify-blob --key release.rsa.pub --bundle fips.full.lock.json.bundle fips.full.lock.json
```

## What else you can do

To check a file with no network access, add --insecure-ignore-tlog to a cosign verify-blob command. This skips the Rekor entry. The full steps for a disconnected network, with the files to carry across, are in [Verify again inside the gap](offline-install.md#verify-again-inside-the-gap).

The release page also carries our apk packages, each signed inside. To check one with the `apk` tool, put `release.rsa.pub` in a folder under that exact name and run `apk verify --keys-dir <folder> <apk file>`, which prints `OK`. The signature covers the package's header, which holds a hash of its files, so `cosign verify-blob` on the whole apk fails.

Witness records are signed with the same key. They are extra evidence, outside these steps.
