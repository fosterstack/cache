# Installing on disconnected networks

This page covers only what differs on a network with no internet access. The rest of the install is in [Install FosterStack Cache](install.md), and nothing on that page needs a connection once the files are across the gap.

The server is one static binary with no runtime dependencies and makes no outbound connection at startup or at runtime. So an air-gapped install means moving the files across, verifying them and running them.

## What to bring across the gap

### Copy-paste: the whole set, on the connected machine

This puts what you need in the current directory. Set `BIN` once.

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

**Bring `cosign` too.** It is a single static binary that a fresh air-gapped machine will not have: download it from [sigstore/cosign releases](https://github.com/sigstore/cosign/releases) and carry it across with the rest. Without it, `sha256sum -c` proves only that the archive matches the checksums file you carried in beside it. The signature is what ties that file to us.

### The full list

From the release page (`https://github.com/fosterstack/cache/releases/tag/vX.Y.Z`), download:

- `cosign` for your platform.
- The archive for your platform: see the [supported platforms table](install.md#supported-platforms) for the file name, for example `fscache_X.Y.Z_linux_amd64.tar.gz`, or `fscache-fips_X.Y.Z_linux_amd64.tar.gz` for the FIPS build.
- `checksums.txt` and `checksums.txt.bundle` (the signature over the checksums file).
- The files that let you check all of this again on the disconnected side, with our public key alone. [Verify again inside the gap](#verify-again-inside-the-gap) uses them:
  - `release.rsa.pub`, the release key (made by step 1 above).
  - `release-key-root.pub`, the root key that vouches for the release key, and `release-key-manifest.json` with `release-key-manifest.sig`, which carry the release key. Fetch them on the connected machine:

    ```sh
    curl -fsSLO "https://raw.githubusercontent.com/fosterstack/cache/v${VERSION}/.github/policy/release-key-root.pub"
    curl -fsSLO "${BASE}/release-key-manifest.json"
    curl -fsSLO "${BASE}/release-key-manifest.sig"
    ```

  - `jq`, for the same reason as `cosign`: a fresh air-gapped machine may not have it.
- To run the container instead of the binary, the image with its signatures. Save it on the connected machine, with `cosign` available:

  ```sh
  cosign save --dir fscache-X.Y.Z-signed ghcr.io/fosterstack/cache:X.Y.Z
  # or, with the FIPS variant:
  cosign save --dir fscache-X.Y.Z-fips-signed ghcr.io/fosterstack/cache:X.Y.Z-fips
  ```

  Carry the whole directory. It holds the image for both `linux/amd64` and `linux/arm64`, and the signature that lets you check the image inside the gap. You also need a container registry inside the gap to load it into; any registry will do.

  A tarball made with `crane pull` holds the image only. It has no signature, so the image can be checked only before the transfer, while you still have registry access. It works with `docker load` below:

  ```sh
  # On the connected machine, with docker/skopeo/crane available:
  crane pull ghcr.io/fosterstack/cache:X.Y.Z fscache-X.Y.Z.tar
  # or, with the FIPS variant:
  crane pull ghcr.io/fosterstack/cache:X.Y.Z-fips fscache-X.Y.Z-fips.tar
  ```

  Images cover `linux/amd64` and `linux/arm64`. `crane pull` takes the one for the machine you run it on, so pull on a host with the destination architecture, or pass `--platform`:

  ```sh
  crane pull --platform linux/arm64 ghcr.io/fosterstack/cache:X.Y.Z fscache-X.Y.Z-arm64.tar
  ```

  With a registry in reach the right image is selected for you. Across a gap, you choose it.

Move the files across by whatever method your environment allows.

## Verify before you trust it — on the connected side, before the transfer

Verify on the connected machine, before you transfer anything: run the two steps in [Copy-paste: the whole set](#copy-paste-the-whole-set-on-the-connected-machine), the release key check and the checksum check.

To verify an image tarball, check the image before you export it, while you still have registry access, with the commands in [Verify our images](verify-images.md).

Then check again on the disconnected side, after the transfer: [Verify again inside the gap](#verify-again-inside-the-gap).

## Verify again inside the gap

The checks above need a network. These need none: they use our public key alone, with the files you carried across. They tell you that our release key signed these exact files and that nothing changed on the way. They do not check Rekor, our public log of signatures, because that needs the internet. A connected machine gets that extra check from the commands in [Verify our images](verify-images.md).

Each `cosign` command prints a warning that it skipped the log check. That is expected here.

### 1. Check the release key

This is the same check as on the Check the release key page. Do it first: it shows that `release.rsa.pub` is the key we publish.

```sh
cosign verify-blob --key release-key-root.pub --signature release-key-manifest.sig --insecure-ignore-tlog release-key-manifest.json
jq -r .public_key release-key-manifest.json > release.rsa.pub
```

Run the second command only if the first prints `Verified OK`. Look at `valid_from` and `valid_to` in `release-key-manifest.json` and compare them with this machine's clock. Stop if the time is before `valid_from` or at or after `valid_to` (`valid_to` is optional).

### 2. Check the binary archive

```sh
cosign verify-blob --key release.rsa.pub --bundle checksums.txt.bundle --insecure-ignore-tlog checksums.txt
LINE=$(awk -v name="${BIN}_${VERSION}_${PLATFORM}.tar.gz" '$2 == name { print; found = 1 } END { exit !found }' checksums.txt) && echo "$LINE" | sha256sum -c -
```

Set `BIN`, `VERSION` and `PLATFORM` as in the first section. The first command must print `Verified OK`; the second must print `OK` for your archive. A changed `checksums.txt` fails the first command.

### 3. Check the container image

Load the saved image into your registry, then check it there. This example uses a registry on this machine at `127.0.0.1:5000`; use the address of yours. Do the same for the FIPS image, with the directory `fscache-X.Y.Z-fips-signed` and the tag `X.Y.Z-fips`.

```sh
cosign load --dir fscache-X.Y.Z-signed 127.0.0.1:5000/fscache:X.Y.Z
cosign verify --key release.rsa.pub --insecure-ignore-tlog 127.0.0.1:5000/fscache:X.Y.Z
```

A good result lists the signature checks and the image's digest. Compare that digest with `image-production` (or `image-fips`) in `digests.json` on the release page. A different key, or an image that was changed, fails with `no matching signatures`.

Run the container from your registry in place of the tarball in the next sections.

## Install: bare binary

Follow [Install](install.md#install) from the `tar xzf` step, since you already have the archive, and use the [systemd unit](install.md#run-it-as-a-service-systemd) from the same page.

## Install: container tarball

```sh
# Docker
docker load -i fscache-X.Y.Z.tar
docker run -d -p 127.0.0.1:8080:8080 -v fscache-data:/home/nonroot ghcr.io/fosterstack/cache:X.Y.Z

# containerd/nerdctl or podman: same idea, their own `load` equivalent
```

The port is open to this machine only. To serve other machines, set `FSCACHE_USERNAME` and `FSCACHE_PASSWORD`. [One-command Docker deploy](docker-deploy.md) explains the volume path and the compose form.

## Ongoing operation without connectivity

- The server makes no outbound network calls. Normal operation needs only the traffic of your own build tools.
- Updates are a manual import: there is no automatic update check. Follow new releases and security advisories through whatever channel your environment allows, such as the GitHub releases feed.
- If your assessor wants our CVE status information on the disconnected side, bring the pages in [Scanning FosterStack in your compliance pipeline](scanning.md) across with the binary.

## FIPS build note

The `-fips` variant (`GOFIPS140=v1.0.0` <!-- pinned: upstream -->) is the same source as the standard build, and everything above applies to it. It is built for `linux/amd64` and `linux/arm64` and is a free download like every other artifact.

It announces itself at startup, which helps in an air gap where you cannot check a registry afterward:

```json
{"msg":"fscache: starting","fips140":"active (Go validated module ..., CMVP cert #5247)", ...}
```
