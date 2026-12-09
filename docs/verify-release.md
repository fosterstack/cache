# Verify a FosterStack Cache release

FosterStack Cache is a self-hosted remote build cache for Gradle and Maven ([README](../README.md)). These steps show that a release is the one we built and signed. If a step fails, stop: do not run the image, and tell us privately ([SECURITY.md](../SECURITY.md#reporting-a-vulnerability)).

Which check covers which file:

- The two images: their signatures, step 2.
- The provenance, SBOMs and lock files: their `.bundle` (signature) files, steps 3 to 5.
- The download archives: the signed `checksums.txt` ([install.md](install.md)).
- Our VEX files: the signed `release-files.sha256` ([using our VEX](using-our-vex.md)).
- The key manifest: our root key, step 1.

You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) and [jq](https://jqlang.org/download/) 1.6 or later. Work in one folder. In each command, replace these values, angle brackets included:

- `<IMAGE_REF>`: `ghcr.io/fosterstack/cache@` and the production image's digest, `image-production` in `digests.json` on the release's page under [Releases](https://github.com/fosterstack/cache/releases).
- `<IMAGE_REF_FIPS>`: the same, with `image-fips`, the digest of the `-fips` image ([fips.md](fips.md)).
- `<TAG>`: the release tag, which names that page, for example v0.3.0.

## 1. Get the release key

Get `release.rsa.pub` from [Check the release key](verify-key.md).

## 2. Image signatures

A pass lists the checks it made.

```sh
cosign verify --key release.rsa.pub <IMAGE_REF>
cosign verify --key release.rsa.pub <IMAGE_REF_FIPS>
```

Pull and run the digest you just verified, not a tag. A tag can move; a digest cannot.

## 3. Provenance

From the page for `<TAG>`, download `provenance.bundle.json`, and `production.sbom.json`, `fips.sbom.json`, `production.full.lock.json` and `fips.full.lock.json`, each with its `.bundle` file.

The provenance records how the images were built. A pass prints `Verified OK`. `--check-claims=false` skips matching it to one file, because step 4 matches it to your images.

```sh
cosign verify-blob-attestation --key release.rsa.pub --bundle provenance.bundle.json \
  --type https://slsa.dev/provenance/v1 --check-claims=false
```

## 4. Digests

The first command prints `true` only if the provenance names both your images. The second lists every digest it names.

```sh
jq -e --arg ref '<IMAGE_REF>' --arg fips '<IMAGE_REF_FIPS>' '.dsseEnvelope.payload | @base64d | fromjson | .predicateType == "https://slsa.dev/provenance/v1" and any(.subject[]; .name == "image-production" and (.digest.sha256 as $d | $ref | endswith("@sha256:" + $d))) and any(.subject[]; .name == "image-fips" and (.digest.sha256 as $d | $fips | endswith("@sha256:" + $d)))' provenance.bundle.json
jq -r '.dsseEnvelope.payload | @base64d | fromjson | (.subject[], .predicate.runDetails.byproducts[]) | .name + " sha256:" + .digest.sha256' provenance.bundle.json
```

## 5. The SBOM and the inputs

Each SBOM (software bill of materials) lists what is in an image. Each lock file lists the packages it was built from. A pass prints `Verified OK`.

```sh
cosign verify-blob --key release.rsa.pub --bundle production.sbom.json.bundle production.sbom.json
cosign verify-blob --key release.rsa.pub --bundle fips.sbom.json.bundle fips.sbom.json
cosign verify-blob --key release.rsa.pub --bundle production.full.lock.json.bundle production.full.lock.json
cosign verify-blob --key release.rsa.pub --bundle fips.full.lock.json.bundle fips.full.lock.json
```

## What else you can do

With no network access, add --insecure-ignore-tlog to a cosign verify-blob command. It then skips Rekor, the public log of our signatures, and checks the signature alone. For a network with no internet, see [Verify again offline](offline-install.md#verify-again-inside-the-gap).

Witness records (signed logs of what each build step read and made) are extra evidence these steps do not need.
