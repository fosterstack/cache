# Verify our images

Every release image and release file is signed with one FosterStack release key, and every signature is recorded in Rekor, a public transparency log. You can check this in a minute with `cosign` and a few standard tools (`curl`, `sed`, `jq`, `base64`, `sha256sum` or `shasum`). None of the commands needs a GitHub token or a registry login.

For a step-by-step guide that also covers the provenance and the SBOMs, see [Verify a release](verify-release.md).

Find the current release first. The other commands use the result:

```sh
VER=$(curl -fsSL https://api.github.com/repos/fosterstack/cache/releases/latest \
        | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')
```

## 1. Verify the signature

A valid signature tells you that the release key signed these exact bytes and that nobody has changed them since. The release key sits in a cloud key service and never leaves it, and only our release workflow can ask the service to sign. You check the image against the matching public key, which we publish in the repository at the release tag:

```sh
curl -fsSLO "https://raw.githubusercontent.com/fosterstack/cache/v${VER}/build/keys/release.rsa.pub"
cosign verify --key release.rsa.pub ghcr.io/fosterstack/cache:${VER}
```

To check that this key is the one the release names, follow [Check the release key](verify-key.md).

## 2. Verify the provenance and the evidence files

The provenance is a signed SLSA statement about how the images were built: which repository, which workflow and which run. A signature alone says who signed an image, not how it was made. The provenance is on the release page as `provenance.bundle.json`, signed with the same key and checked the same way. It names each image (production and `-fips`) by digest, so you can compare those digests with the digest of the image you pulled. [Verify a release](verify-release.md) has the commands.

Neither check says whether an image was scanned or tested. The signed evidence files below cover that.

### The signed evidence files

We sign each of these files with the release key and publish it with a bundle that holds the signature and its Rekor entry:

- `production.sbom.json` and `fips.sbom.json`, the lists of what is in each image
- `production.full.lock.json` and `fips.full.lock.json`, the packages each image was assembled from
- `vendor-evidence.json` and `dependency-list.json`, which describe the Go dependencies
- `policy.json`
- `checksums.txt`, which covers the release archives
- `release-files.sha256`, which covers the manifest, the VEX files and the other metadata files

A bundle is named after its file with `.bundle` added, for example `vendor-evidence.json.bundle`. The one exception is the policy, whose bundle is `release-policy.bundle`. To check one file:

```sh
cosign verify-blob --key release.rsa.pub --bundle checksums.txt.bundle checksums.txt
```

The release also carries the Witness records of each build and check job, as `*-collection.json` files. They are extra evidence for anyone who uses Witness, the tool that recorded each job; you do not need them to verify an image.

### The release manifest

The release manifest lists everything a release ships, with checksums. We attach it to each image (production and `-fips`) as a cosign attestation of type `https://fosterstack.com/attestations/release-manifest/v1`, signed with the release key. You verify it on the image, not on the `release-manifest.json` file from the release page, which has no signature of its own:

```sh
cosign verify-attestation --key release.rsa.pub \
  --type https://fosterstack.com/attestations/release-manifest/v1 \
  ghcr.io/fosterstack/cache:${VER} > manifest-att.json
```

The OpenVEX, CSAF and inspector-filters files have no signature of their own either. The signed manifest records their checksums, and the signed `release-files.sha256` covers them. Download them and check them against the manifest:

```sh
for f in release-manifest.json fosterstack-cache.openvex.json \
           "fosterstack-cache-v${VER}.csaf.json" "fosterstack-cache-v${VER}.inspector-filters.json"; do
  curl -fsSLO "https://github.com/fosterstack/cache/releases/download/v${VER}/${f}"
done

jq -r '.payload' manifest-att.json | base64 -d \
  | jq -r '.predicate.vex[] | "\(.sha256)  \(.file)"' > vex.sha256
sha256sum -c vex.sha256    # or: shasum -a 256 -c vex.sha256
```

Each line must print `OK`. (`base64 -d` works on GNU coreutils and on macOS 14 and later. On older macOS, use `base64 -D`.)

## 3. Tags and images

| Tag | What it is |
|---|---|
| `X.Y.Z` | The production image. Deploy this one. |
| `X.Y.Z-fips` | The same source built with `GOFIPS140=v1.0.0`, Go's FIPS 140-3 validated module. See [FIPS 140-3](fips.md). |
| `X.Y` | Floating: moves to every final release of that line. |
| `X` and `latest` | Floating: move only when the release is the highest released version. |

The `-fips` image has its exact tag only. Both images are signed the same way.

Each image holds only the packages named in [`build/apko.yaml`](../build/apko.yaml) (`build/apko-fips.yaml` for `-fips`): the base layout, time zone data and `fscache`. There is no base image, no shell, no package manager and no coreutils, and there is no debug image. `docker exec ... sh` fails by design. A minimal image gives an attacker fewer tools, but it is not a sandbox: it does not stop code execution or anything the process can do with its own permissions. We patch the packages by publishing a new release, not on the running image. To troubleshoot, run a separate toolbox container; see [Troubleshooting without a shell](docker-deploy.md#troubleshooting-without-a-shell-in-the-image).

Each tag is a multi-arch index for `linux/amd64` and `linux/arm64`. `cosign verify` checks the index digest, which covers both platforms, so one check covers every architecture. To see what the index holds:

```sh
docker manifest inspect ghcr.io/fosterstack/cache:${VER} \
  | jq -r '.manifests[] | "\(.platform.os)/\(.platform.architecture)\t\(.digest)"'
# linux/amd64     sha256:d26325eb...
# linux/arm64     sha256:ba6e3cc6...
# unknown/unknown sha256:5c1e9a07...
# unknown/unknown sha256:77b0d2f3...
```

The two `unknown/unknown` entries are our VEX statements, one per platform, attached to the index. Signatures and the other attestations are separate objects tied to the index digest.

### The Docker Hub mirror

We mirror the same images, with the same digests, at `docker.io/fosterstack/cache`. GHCR is the main copy. Signatures verify the same way against either registry, because verification uses the digest. The release-manifest attestation is required on GHCR and best effort on Docker Hub, so verify it against GHCR. Docker Hub limits anonymous pulls by your IP address; if you hit the limit, sign in with a free Docker account or pull from GHCR.

## 4. Verify the binary archives

For environments without containers or without internet access, each release also ships Linux archives (`fscache` and `fscache-fips`, for linux/amd64 and linux/arm64). See [Install FosterStack Cache](install.md) or [Installing on disconnected networks](offline-install.md). `checksums.txt` covers every archive, and its signature bundle is `checksums.txt.bundle`:

```sh
# Download checksums.txt and checksums.txt.bundle from the release page, then:
cosign verify-blob --key release.rsa.pub --bundle checksums.txt.bundle checksums.txt

# Check the archive you downloaded (VER is set at the top of this page; PLATFORM and BIN as in the install page)
PLATFORM=linux_amd64   # or linux_arm64
BIN=fscache            # fscache-fips for the FIPS build
LINE=$(awk -v name="${BIN}_${VER}_${PLATFORM}.tar.gz" '$2 == name { print; found = 1 } END { exit !found }' checksums.txt) && echo "$LINE" | sha256sum -c -
```

## 5. Enforcing this in your own cluster (Kyverno)

If you want your cluster to *require* this signature when a pod is admitted,
and not rely on checking by hand, here is a starting Kyverno policy. Kyverno is
a Kubernetes policy engine. This policy restricts a namespace to images signed
with this repository's release key:

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-fosterstack-cache-signature
spec:
  validationFailureAction: Enforce
  background: false
  rules:
    - name: verify-signature
      match:
        any:
          - resources:
              kinds: ["Pod"]
      verifyImages:
        - imageReferences:
            - "ghcr.io/fosterstack/cache:*"
          attestors:
            - entries:
                - keys:
                    publicKeys: |-
                      -----BEGIN PUBLIC KEY-----
                      (the contents of release.rsa.pub, fetched from the release tag)
                      -----END PUBLIC KEY-----
```

This is a starting point, not a turnkey compliance artifact. Review it against
your own cluster's admission-control setup.
