# Using our VEX with your scanner

FosterStack Cache is a self-hosted remote build cache for Gradle and Maven, shipped as container images ([README](../README.md)). A scanner reports every vulnerability it finds in a package, including ones that cannot be exploited in our images. A VEX statement is our published note that such a finding does not affect you, with the reason. Load ours and your scanner stops reporting the vulnerabilities we have assessed as not affecting you, and keeps reporting the rest.

## Get the files for your release

The files are on the release page of the version you run, so start by setting that version. Replace `X.Y.Z` with the version you run, as in your image tag but without the leading `v`. Run every command on this page in that same terminal, in one folder.

```sh
VER=X.Y.Z
```

The next command looks up the digest of the image you run: the `sha256:` value that names one exact image. It prints the digest of the image for both chips, amd64 and arm64. The VEX files name that digest, and the later steps use it. It needs Docker with its `buildx` plugin. If you run the `-fips` image, use `cache:v${VER}-fips` in this command. The files you download next are the same for both images.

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

Before you load anything, check that the files are ours. You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) and [jq](https://jqlang.org/download/) for this. The image carries a signed list of each file's checksum, and this command compares your downloads with it. Every line must say `OK`. If anything else appears, stop: do not load the files, and tell us through [GitHub's private vulnerability reporting](https://github.com/fosterstack/cache/security/advisories/new). On macOS, use `shasum -a 256 -c` in place of `sha256sum -c`. On macOS 13 and earlier, also use `base64 -D` in place of `base64 -d`.

```sh
(set -eo pipefail
cosign verify-attestation "ghcr.io/fosterstack/cache@${DIGEST}" \
  --type https://fosterstack.com/attestations/release-manifest/v1 \
  --key release.rsa.pub > release-manifest.attestation.json
jq -r '.payload' release-manifest.attestation.json | base64 -d | jq '.predicate' > release-manifest.verified.json
jq -r '.vex[] | "\(.sha256)  \(.file)"' release-manifest.verified.json | sha256sum -c
)
```

## Grype

[Grype](https://github.com/anchore/grype#installation) reads the OpenVEX file when it scans and leaves out the findings we state do not affect you. Use Grype 0.118.0 or later; earlier versions apply none of our statements. <!-- pinned: upstream -->

```sh
grype "ghcr.io/fosterstack/cache@${DIGEST}" --vex fosterstack-cache.openvex.json
```

## Amazon Inspector

Inspector takes our statements as suppression rules: rules in your account that hide a finding. Each rule hides one CVE (one known vulnerability) for one package, on our image digests only, so it hides nothing on any other image.

You need the [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html), signed in to the account and Region where Inspector scans your copy of our image. That sign-in needs permission to call `inspector2:CreateFilter`, `inspector2:ListFilters` and `inspector2:DeleteFilter`. This command makes one rule for each entry in the file:

```sh
(set -o pipefail; jq -c '.filters[]' "fosterstack-cache-v${VER}.inspector-filters.json" | while read -r f; do aws inspector2 create-filter --cli-input-json "$f" || exit 1; done)
```

Each rule's name starts with `fosterstack-cache-v` and the release's version. When you move to a new release, remove the rules of the release before it, then load the new release's file. In this command, replace `X.Y.Z` with the version whose rules you remove:

```sh
OLD=X.Y.Z
(set -o pipefail; aws inspector2 list-filters --output json | jq -r --arg p "fosterstack-cache-v${OLD}-" '.filters[] | select(.name | startswith($p)) | .arn' | while read -r arn; do aws inspector2 delete-filter --arn "$arn" > /dev/null || exit 1; done)
```

If the load stops partway, some of its rules exist already. Remove them with the same command, with `OLD` set to the version you were loading, then run the load again.

## Google Artifact Analysis

You need the [gcloud CLI](https://cloud.google.com/sdk/docs/install), signed in with `gcloud auth login` to the Google Cloud project that holds your copy of our image. Loading VEX needs the Container Analysis Notes Editor role (`roles/containeranalysis.notes.editor`) on that project.

Google applies our statements only to the image the file names, so first set the path of your own copy of our image in Artifact Registry. Replace `my-project` with your project and `my-repo` with your Artifact Registry repository:

```sh
IMAGE=us-docker.pkg.dev/my-project/my-repo/cache
```

Your copy must have the same digest as ours. A copy made by digest keeps it. For example, with [crane](https://github.com/google/go-containerregistry/blob/main/cmd/crane/README.md) signed in to your registry: `crane copy "ghcr.io/fosterstack/cache@${DIGEST}" "$IMAGE:v${VER}"`.

Then load the statements. The command first writes your image path into a copy of the file, `vex-for-my-image.json`, then loads that copy. Google's loader reads only statements about the whole image, so a finding we state for one package inside it stays reported. Google's VEX upload is a preview feature and may change.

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
