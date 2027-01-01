# Installing on disconnected networks

This page covers only what differs on a network with no internet access. The rest of the install is in [Install FosterStack Cache](install.md), and nothing on that page needs a connection once the files are across the gap.

The server is one static binary with no runtime dependencies and makes no outbound connection at startup or at runtime. So an air-gapped install means moving the files across, verifying them and running them.

## What to bring across the gap

### Copy-paste: the whole set, on the connected machine

This puts what you need in the current directory. Set `BIN` once, and set `PLATFORM` to `linux_arm64` on an arm64 machine.

```sh
VERSION=$(curl -fsSL https://api.github.com/repos/fosterstack/cache/releases/latest \
            | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')
PLATFORM=linux_amd64
BIN=fscache            # or fscache-fips for the FIPS build (Linux only)
BASE="https://github.com/fosterstack/cache/releases/download/v${VERSION}"

curl -fsSLO "${BASE}/${BIN}_${VERSION}_${PLATFORM}.tar.gz"
curl -fsSLO "${BASE}/checksums.txt"
curl -fsSLO "${BASE}/checksums.txt.bundle"
```

Verify before the transfer, while you still have a network. Do both steps:

```sh
# 1. Prove the checksums file is ours (the release key is in the repository at the release tag)
curl -fsSLO "https://raw.githubusercontent.com/fosterstack/cache/v${VERSION}/build/keys/release.rsa.pub"
cosign verify-blob --key release.rsa.pub --bundle checksums.txt.bundle checksums.txt

# 2. Prove your archive matches it — just the one line you care about
LINE=$(awk -v name="${BIN}_${VERSION}_${PLATFORM}.tar.gz" '$2 == name { print; found = 1 } END { exit !found }' checksums.txt) && echo "$LINE" | sha256sum -c -
```

To check that this key is the one the release names, follow [Check the release key](verify-key.md).

`sha256sum -c checksums.txt` on its own fails, because you did not download every archive. The `awk` step picks out your archive's line and fails if there is none, so a wrong `BIN`, `VERSION` or `PLATFORM` cannot pass.

**Bring `cosign` 3.1.4 or later too.** It is a single static binary that a fresh air-gapped machine will not have: download it from [sigstore/cosign releases](https://github.com/sigstore/cosign/releases) and carry it across with the rest. Without it, `sha256sum -c` proves only that the archive matches the checksums file you carried in beside it. The signature is what ties that file to us. <!-- pinned: upstream -->

**Bring `jq` too**, from [jqlang/jq releases](https://github.com/jqlang/jq/releases): step 1 of [Verify again inside the gap](#verify-again-inside-the-gap) uses it. The health check on the install page uses `curl`. If the disconnected machine has no HTTP client, bring one across with the other files.

### The full list

Besides `cosign` and `jq`, download these from the release page (`https://github.com/fosterstack/cache/releases/tag/vX.Y.Z`):

- The archive for your platform: see the [supported platforms table](install.md#supported-platforms) for the file name, for example `fscache_X.Y.Z_linux_amd64.tar.gz`, or `fscache-fips_X.Y.Z_linux_amd64.tar.gz` for the FIPS build.
- `checksums.txt` and `checksums.txt.bundle` (the signature over the checksums file).
- The files that let you check all of this again on the disconnected side, with our public key alone. [Verify again inside the gap](#verify-again-inside-the-gap) uses them:
  - `release.rsa.pub`, the release key (downloaded by step 1 above).
  - `release-key-root.pub`, the root key. It vouches for the release key.
  - `release-key-manifest.json` and `release-key-manifest.sig`. They carry the release key, signed by the root key.
  - `digests.json`. It lists each image's digest, for step 3 inside the gap.

  Fetch these four files on the connected machine:

    ```sh
    curl -fsSLO "https://raw.githubusercontent.com/fosterstack/cache/v${VERSION}/.github/policy/release-key-root.pub"
    curl -fsSLO "${BASE}/release-key-manifest.json"
    curl -fsSLO "${BASE}/release-key-manifest.sig"
    curl -fsSLO "${BASE}/digests.json"
    ```

- To run the container instead of the binary, the image with its signatures. Save it on the connected machine, with `cosign` available:

  ```sh
  cosign save --dir fscache-X.Y.Z-signed ghcr.io/fosterstack/cache:vX.Y.Z
  # or, with the FIPS variant:
  cosign save --dir fscache-X.Y.Z-fips-signed ghcr.io/fosterstack/cache:vX.Y.Z-fips
  ```

  Carry the whole directory. It holds the image for both `linux/amd64` and `linux/arm64`, and the signature that lets you check the image inside the gap. You also need a container registry inside the gap to load it into; any registry will do.

  A `crane pull` tarball holds the image only, with no signature: check it before the transfer. It works with `docker load` below:

  ```sh
  # On the connected machine, with docker/skopeo/crane available:
  crane pull ghcr.io/fosterstack/cache:vX.Y.Z fscache-X.Y.Z.tar
  # or, with the FIPS variant:
  crane pull ghcr.io/fosterstack/cache:vX.Y.Z-fips fscache-X.Y.Z-fips.tar
  ```

  Images cover `linux/amd64` and `linux/arm64`. `crane pull` takes the one for the machine you run it on, so pull on a host with the destination architecture, or pass `--platform`:

  ```sh
  crane pull --platform linux/arm64 ghcr.io/fosterstack/cache:vX.Y.Z fscache-X.Y.Z-arm64.tar
  ```

  With a registry in reach the right image is selected for you. Across a gap, you choose it.

Move the files across by whatever method your environment allows.

## Verify before you trust it — on the connected side, before the transfer

Verify on the connected machine, before you transfer anything: run the two steps in [Copy-paste: the whole set](#copy-paste-the-whole-set-on-the-connected-machine), the release key check and the checksum check.

To verify an image tarball, check the image before you export it, while you still have registry access, with the commands in [Verify a release](verify-release.md).

Then check again on the disconnected side, after the transfer: [Verify again inside the gap](#verify-again-inside-the-gap).

## Verify again inside the gap

These checks need no network: they use our public key alone, with the files you carried across, and skip the Rekor log check that [Verify a release](verify-release.md) does when connected.

### 1. Check the release key

```sh
cosign verify-blob --key release-key-root.pub --signature release-key-manifest.sig --insecure-ignore-tlog release-key-manifest.json
jq -r .public_key release-key-manifest.json > release.rsa.pub
```

Run the second command only if the first prints `Verified OK`. Then check the dates in `release-key-manifest.json` (`jq '{valid_from, valid_to}' release-key-manifest.json` prints them). This machine's clock must be at or after `valid_from` and before `valid_to`. A manifest with no `valid_to` has no end date.

### 2. Check the binary archive

```sh
cosign verify-blob --key release.rsa.pub --bundle checksums.txt.bundle --insecure-ignore-tlog checksums.txt
LINE=$(awk -v name="${BIN}_${VERSION}_${PLATFORM}.tar.gz" '$2 == name { print; found = 1 } END { exit !found }' checksums.txt) && echo "$LINE" | sha256sum -c -
```

Set `BIN`, `VERSION` and `PLATFORM` by hand first (for example `VERSION=X.Y.Z`). Expect `Verified OK`, then `OK` for your archive.

### 3. Check the container image

Load the saved image into your registry, then check it there. This example uses a registry on this machine at `127.0.0.1:5000`; use the address of yours. Do the same for the FIPS image, with the directory `fscache-X.Y.Z-fips-signed` and the tag `X.Y.Z-fips`.

With cosign 3.1.6 or later, add `--new-bundle-format=false` to the second command. Without it, cosign rejects even a genuine image. <!-- pinned: upstream -->

```sh
cosign load --dir fscache-X.Y.Z-signed 127.0.0.1:5000/fscache:X.Y.Z
cosign verify --key release.rsa.pub --insecure-ignore-tlog 127.0.0.1:5000/fscache:X.Y.Z
```

A good result lists the image's digest: compare it with `image-production` (or `image-fips`) in the carried `digests.json`. A wrong key or a changed image fails with `no matching signatures`.

To run the container from your registry, use the `docker run` command of [Install: container tarball](#install-container-tarball) below. Skip its `docker load`, and use your registry's image name (here `127.0.0.1:5000/fscache:X.Y.Z`) in place of `ghcr.io/fosterstack/cache:vX.Y.Z`.

## Install: bare binary

Follow [Install](install.md#install) from the `tar xzf` step, since you already have the archive, and use the [systemd unit](install.md#run-it-as-a-service-systemd) from the same page.

## Install: container tarball

```sh
# Docker
docker load -i fscache-X.Y.Z.tar
docker run -d -p 127.0.0.1:8080:8080 -v fscache-data:/home/nonroot \
  -e FSCACHE_USERNAME=gradle -e FSCACHE_PASSWORD=change-me ghcr.io/fosterstack/cache:vX.Y.Z

# containerd/nerdctl or podman: same idea, their own `load` equivalent
```

Put a password of your own in place of `change-me`. The port is open to this machine only. To serve other machines, turn on HTTPS first. [One-command Docker deploy](docker-deploy.md) explains the volume path and the compose form.

## Ongoing operation without connectivity

- The server makes no outbound network calls. Normal operation needs only the traffic of your own build tools.
- Updates are a manual import: there is no automatic update check. Follow new releases and security advisories through whatever channel your environment allows, such as the GitHub releases feed.
- If your assessor wants our CVE status information on the disconnected side, bring the pages in [Scanning FosterStack in your compliance pipeline](scanning.md) across with the binary.

## FIPS build note

The `-fips` variant is the same source as the standard build, built with Go's FIPS 140-3 cryptographic module (the `GOFIPS140=v1.26.0` <!-- pinned: upstream -->build setting). Everything above applies to it. It is built for `linux/amd64` and `linux/arm64` and is a free download like every other artifact.

It announces itself at startup, which helps in an air gap where you cannot check a registry afterward:

```json
{"msg":"fscache: starting","fips140":"active (Go validated module ..., CMVP cert #5581)", ...}
```
