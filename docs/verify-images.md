# Verify our images

Every FosterStack Cache release is signed and provenance-attested — not by
us claiming it, but by a chain you can check yourself
in under a minute, with `cosign` plus standard tools (`curl`,
`sed`, `jq`, `base64`, `sha256sum` or `shasum`).

None of the commands below needs a GitHub token or a registry
login. They find the release and fetch files with `curl`, and check them
with `cosign`, `sha256sum` or `shasum`, `jq` and `base64`.

Run this once to find the current release. The other commands use the result:

```sh
VER=$(curl -fsSL https://api.github.com/repos/fosterstack/cache/releases/latest \
        | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')
```

## 1. Verify the signature

You verify two different things on an image, and they answer two
different questions. **The signature** answers: did FosterStack's release
workflow sign these exact bytes? It vouches for who signed the artifact and
that the bytes are unchanged. It says nothing more.

```sh
# The public image signature is made with the FosterStack release key by
# the Sign stage (the sign-check job of release.yml). Fetch the release public key from the release tag and
# check the image against it.
curl -fsSLO "https://raw.githubusercontent.com/fosterstack/cache/v${VER}/build/keys/release.rsa.pub"
cosign verify --key release.rsa.pub ghcr.io/fosterstack/cache:${VER}
```

The release key lives in a cloud key service and never leaves it. Only the
Sign jobs of `release.yml` can ask the service to sign, and nothing in the
workflow can read the key. The Release stage holds no key: it pushes the
signatures the Sign stage made, after checking each against the public key.
Each signature is also recorded in Rekor, a public
transparency log.

## 2. Verify the provenance

**The provenance** answers a different question: what *produced* these
bytes? It is a signed SLSA statement about the build: which repository,
which workflow file and which run. That is more than a signature over the
artifact. A valid signature with no provenance tells you who signed, but not
how the thing was built.

The Sign stage (the `sign` job of `release.yml`) writes and signs the provenance.
It signs with the release key, through the cloud key service (the `kms-sign` step).
The Release stage verifies the provenance before anything is published.

The provenance is attached to the GitHub release as `provenance.json`. Its
signature bundle is `provenance.bundle.json`, and its Rekor entry is
`provenance.rekor.json`.

Check it against the release public key `release.rsa.pub` that you fetched in
section 1. There is no certificate identity or issuer to check.

The provenance names each image (`production` and `-fips`) by digest. Compare
those digests with the digest of the image you pulled.

The step-by-step commands are in the v0.3.0 release guide, <!-- pinned: historical -->
[`docs/verify-release.md`](verify-release.md). Its commands are TO-VERIFY (not yet run) until a release run has run them.

Neither step tells you whether the artifact was scanned or tested. Other
stages of the chain make those statements separately. See "Verify the whole
chain" below.

## 2b. Verify the whole chain

The chain has five stages: Build, Sign, Rebuild, Check and Release
(see [`RELEASING.md`](../RELEASING.md)). Each stage checks the work before it:

- Release verifies the signed records of the stages before it.
- Sign checks the records of the jobs that build things, and then signs them. It checks Build's records against the artifacts Build hands over, and Rebuild's records against Build's digest list.

The records are attached to the release, so you can verify them too. They are
Witness records (Witness is the tool that records what each job did):

- Build: `build-collection.json`, `digests.json`, `items.json`
- Rebuild: `rebuild-collection.json`, `verdict.json`
- Check: the `scanners`, `acceptance` and `runtime` collections of each of the two runners, attached as `ubuntu-24.04-scanners-collection.json`, `ubuntu-24.04-arm-scanners-collection.json` and so on

The jobs that build or run workloads hold no signing identity. The Sign stage
(the `sign`, `sign-rebuild` and `sign-check` jobs of `release.yml` at the release tag)
signs Build's, Rebuild's and Check's records with the KMS key (the key in the cloud key service).

Two signed lists cover the other release files. The signed `release-files.sha256`
covers `release-manifest.json`, the OpenVEX file, the CSAF file and the
inspector-filters file. The signed `checksums.txt` covers the archives.
Verify each one with the release key (fetched as above):

```sh
cosign verify-blob --key release.rsa.pub --bundle checksums.txt.bundle checksums.txt
cosign verify-blob --key release.rsa.pub --bundle release-files.sha256.bundle release-files.sha256
```

### The signed evidence files

Besides the images, the Sign stage (the `sign-check` job) signs each of the
files below with the release key (the same key as the images); the Release stage
checks each signature and attaches it. Each signature
has a Rekor entry, and the release carries each file with its bundle:

- `<variant>.sbom.json` and `<variant>.full.lock.json`, for `production` and `fips`
- `vendor-evidence.json`
- `dependency-list.json`
- `policy.json` (its bundle is `release-policy.bundle`)
- `checksums.txt`
- `release-files.sha256`

Each bundle is named after its file with `.bundle` added
(`vendor-evidence.json.bundle`, `production.sbom.json.bundle`). The policy's
bundle is the exception: `release-policy.bundle`.

To verify one, use the release public key `release.rsa.pub` that you fetched in
section 1: `cosign verify-blob --key release.rsa.pub
--bundle NAME.bundle FILE`.

The Witness records themselves are the `*-collection.json` files. The Sign jobs of
`release.yml` sign Build's, Rebuild's and Check's. They are extra evidence that anyone with
Witness can check. The release guide,
[`docs/verify-release.md`](verify-release.md), does not cover them.
[`RELEASING.md`](../RELEASING.md) describes the stages that make them.

### The release manifest

**Verifying the release manifest.** Before the GitHub release is published, the
Release stage attaches the release manifest to each public image digest
(production and `-fips`).
It attaches the manifest as a cosign attestation (predicate type
`https://fosterstack.com/attestations/release-manifest/v1`), signed with the
release key. The attestation is stored as a referrer of the image, so you find it
through the image digest and not through a separate tag. It goes to GHCR, which is
authoritative, and to the Docker Hub mirror, on a best-effort basis.

The Sign stage made that signature, with the release key. `release-manifest.json` is also a release file, covered by the signed `release-files.sha256`.

The `release-manifest.json` on the release page has the same content. It has
no separate signature file, and `gh attestation verify <file>` does not apply
to it. The manifest is an attestation on the image, so verify it on the image
(anonymous, no token):

```sh
cosign verify-attestation --key release.rsa.pub \
  --type https://fosterstack.com/attestations/release-manifest/v1 \
  ghcr.io/fosterstack/cache:${VER} > manifest-att.json
```

`release.rsa.pub` is the release public key that you fetched in section 1.

The OpenVEX, CSAF and inspector-filters files on the release page have no
signature of their own. Two things cover them: the sha256 values recorded in the
signed manifest, and the signed `release-files.sha256`. The `cosign
verify-blob` and `sha256sum -c` commands for that list are in
[`RELEASING.md`](../RELEASING.md#archives-and-metadata-files). Check the
downloaded files against the manifest:

```sh
for f in release-manifest.json fosterstack-cache.openvex.json \
           "fosterstack-cache-v${VER}.csaf.json" "fosterstack-cache-v${VER}.inspector-filters.json"; do
  curl -fsSLO "https://github.com/fosterstack/cache/releases/download/v${VER}/${f}"
done

jq -r '.payload' manifest-att.json | base64 -d \
  | jq -r '.predicate.vex[] | "\(.sha256)  \(.file)"' > vex.sha256
sha256sum -c vex.sha256    # or: shasum -a 256 -c vex.sha256
```

Each line must print `OK`. (`base64 -d` works on GNU coreutils and on
macOS 14 and later. On older macOS, use `base64 -D`.)

### The Docker Hub mirror

The same images, with the same digests, are mirrored at
`docker.io/fosterstack/cache` for tooling that defaults to Docker Hub.
GHCR is canonical.

The image signatures are made in both registries, and they verify the same way
against either one. Verification uses the digest, not the registry.

The one exception is the release-manifest attestation. It is required on GHCR.
On Docker Hub it is attached on a best-effort basis: the release step warns and
continues when Docker Hub refuses it. So verify the manifest attestation
against GHCR.

One practical note: Docker Hub limits anonymous pulls by the **puller's** IP
and login, not by anything we control. If you hit a limit, authenticate with
any free Docker account or pull from GHCR.

## 3. Which tags to verify

| Tag | Shell | What it is |
|---|---|---|
| `X.Y.Z` | none | Production. Deploy this one. |
| `X.Y.Z-fips` | none | Same source built with `GOFIPS140=v1.0.0` (Go's CMVP FIPS 140-3 validated module) | <!-- pinned: upstream -->
| `X.Y` | — | Floating: moves to every final release of that line |
| `X` / `latest` | — | Floating: move only when the release is the highest released version |

There is no base image: each image holds only the packages named in <!-- pinned: historical -->
[`build/apko.yaml`](../build/apko.yaml) (base layout, time zone data and `fscache`),
pinned by the lock files in `build/locks/`.

Both variants of every release are signed the same way. The `-fips` image has
its exact tag only; it has no floating tags.

### The images have no shell

Production and `-fips` contain the `fscache` binary and a few packages
(base layout, time zone data; see `build/apko.yaml`). They have
no shell, no package manager and no coreutils. Running `docker exec ... sh` in
them fails, by design.

What this gives you:

- An attacker who gets code execution has no tools on the image to work with.
  There is no `sh` for a reverse-shell one-liner, and nothing to download or
  install helpers with.
- The OS package surface is small: just those few packages. We patch them by
  publishing a new release, not on the running image.

What it does not prevent:

- code execution itself
- anything an attacker can do through the process's own capabilities and syscalls
- attacks that bring their own tools

A minimal image narrows the toolbox. It is not a sandbox.

To troubleshoot, run a separate toolbox container that shares the server's
network and process namespaces; see
[Troubleshooting without a shell](docker-deploy.md#troubleshooting-without-a-shell-in-the-image).

Each tag is a multi-arch manifest (`linux/amd64` and `linux/arm64`). The
`cosign verify` command above checks the **index digest**. That digest covers
both platform manifests, so one verification covers every architecture. To see
what the index contains:

```sh
docker manifest inspect ghcr.io/fosterstack/cache:${VER} \
  | jq -r '.manifests[] | "\(.platform.os)/\(.platform.architecture)\t\(.digest)"'
# linux/amd64     sha256:d26325eb...
# linux/arm64     sha256:ba6e3cc6...
# unknown/unknown sha256:5c1e9a07...
# unknown/unknown sha256:77b0d2f3...
```

The published index is the final index. It holds the platform manifests plus
one VEX attestation child per platform. (VEX is our statement on whether a known
vulnerability affects the image.) These children list with the platform
`unknown/unknown`, so the jq filter above also prints them, as the last two
lines. Signatures and the other attestations are separate artifacts, tied to the
index digest. The digests we sign and attest for a release are the final
index's digests.

## 4. Verify the binary archives

Container images aren't the only thing we release. Bare-binary releases are for
environments without containers or without internet access. See
[Install FosterStack Cache](install.md), or
["Installing on disconnected networks"](offline-install.md) for the air-gap
path. Each release ships a `checksums.txt` that covers every archive. It also
ships a signature for that file, made with the release key, as a bundle:

```sh
# Download checksums.txt and checksums.txt.bundle from the release page, then:
cosign verify-blob --key release.rsa.pub --bundle checksums.txt.bundle checksums.txt

# Check the archive you downloaded (VER is set at the top of this page; PLATFORM and BIN as in the install page)
PLATFORM=linux_amd64   # or linux_arm64
BIN=fscache            # fscache-fips for the FIPS build (Linux only)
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

## Why this matters more than most vendors' equivalent page

Free and paid tiers pull the exact same bytes. There is no "trust us" tier.
Everything on this page works the same whether or not you pay us anything.
