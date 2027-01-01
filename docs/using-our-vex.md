# Using our VEX with your scanner

A scanner reports every vulnerability it finds in a package, including ones that cannot be exploited in our images. A VEX statement is our published note that such a finding does not affect you, with the reason. Load ours and your scanner stops reporting the vulnerabilities we have assessed as not affecting you, and keeps reporting the rest.

## Get the files for your release

The files are on the release page of the version you run, so start by setting that version:

```sh
VER=X.Y.Z
```

The next command looks up the digest of the image you run, which the later steps use. It needs Docker with its `buildx` plugin. For the FIPS image, use `cache:v${VER}-fips` in it.

```sh
DIGEST=$(docker buildx imagetools inspect "ghcr.io/fosterstack/cache:v${VER}" --format '{{.Manifest.Digest}}')
```

Then download the three files and the release key:

```sh
curl -fsSLO "https://github.com/fosterstack/cache/releases/download/v${VER}/fosterstack-cache.openvex.json"
curl -fsSLO "https://github.com/fosterstack/cache/releases/download/v${VER}/fosterstack-cache-v${VER}.inspector-filters.json"
curl -fsSLO "https://github.com/fosterstack/cache/releases/download/v${VER}/fosterstack-cache-v${VER}.csaf.json"
curl -fsSLO "https://raw.githubusercontent.com/fosterstack/cache/v${VER}/build/keys/release.rsa.pub"
```

To check that this key is the one the release names, follow [Check the release key](verify-key.md).

Before you load anything, check that the files are ours. You need `cosign` 3.1.4 or later and `jq` for this. The image carries a signed list of each file's checksum, and this command compares your downloads with it. Every line must say `OK`; if anything else appears, stop and do not load the files. On macOS, use `shasum -a 256 -c` in place of `sha256sum -c`, and `base64 -D` in place of `base64 -d` before macOS 14. <!-- pinned: upstream -->

```sh
(set -eo pipefail
cosign verify-attestation "ghcr.io/fosterstack/cache@${DIGEST}" \
  --type https://fosterstack.com/attestations/release-manifest/v1 \
  --key release.rsa.pub > release-manifest.attestation.json
jq -r '.payload' release-manifest.attestation.json | base64 -d | jq '.predicate' > release-manifest.verified.json
jq -r '.vex[] | "\(.sha256)  \(.file)"' release-manifest.verified.json | sha256sum -c
)
```

If the `statements` list in `fosterstack-cache.openvex.json` is empty, the release has no statements and you have nothing to load.

## Grype

Grype reads the OpenVEX file when it scans and leaves out the findings we state do not affect you. Use Grype 0.118.0 or later; earlier versions apply none of our statements. <!-- pinned: upstream -->

```sh
grype "ghcr.io/fosterstack/cache@${DIGEST}" --vex fosterstack-cache.openvex.json
```

## Amazon Inspector

Inspector takes our statements as suppression rules in your account, so run this with permission to call `inspector2:CreateFilter`. Each rule hides one CVE for one package on our image digests only, so it hides nothing on any other image.

```sh
(set -o pipefail; jq -c '.filters[]' "fosterstack-cache-v${VER}.inspector-filters.json" | while read -r f; do aws inspector2 create-filter --cli-input-json "$f" || exit 1; done)
```

## Google Artifact Analysis

Google applies our statements only to the image the file names, so first set the path of your own copy of our image in Artifact Registry:

```sh
IMAGE=us-docker.pkg.dev/my-project/my-repo/cache
```

Your copy must have the same digest as ours. A copy made by digest keeps it, for example `crane copy "ghcr.io/fosterstack/cache@${DIGEST}" "$IMAGE:v${VER}"`.

Then load the statements. Google's loader reads only statements about the whole image, so a finding we state for one package inside it stays reported. Google's VEX upload is a preview feature and may change.

```sh
jq --arg u "$IMAGE" --arg d "$DIGEST" '.product_tree.branches |= map(if (.product.product_identification_helper.purl | startswith("pkg:oci/cache@" + $d + "?")) then .name = $u else . end)' "fosterstack-cache-v${VER}.csaf.json" > vex-for-my-image.json && gcloud artifacts vulnerabilities load-vex --source=vex-for-my-image.json --uri="$IMAGE@$DIGEST"
```

## Docker Scout

Docker Scout reads our statements from the image itself; tell it to trust our name:

```sh
docker scout cves --vex-author '^FosterStack LLC$' "registry://ghcr.io/fosterstack/cache@${DIGEST}"
```

Scout then leaves out the findings we state do not affect you.

When you move to a new release, download that release's files and load them again.
