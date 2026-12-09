# Installing on disconnected networks

This page covers only what differs on a network with no internet access. The rest of the install is in [Install FosterStack Cache](install.md), and nothing on that page needs a connection once the files are across the gap.

The server is one static binary with no runtime dependencies and makes no outbound connection at startup or at runtime. So an air-gapped install means moving the files across, verifying them and running them.

On this page, "the gap" is the break between a machine with internet access, where you download, and your disconnected network, where the server runs.

## What to bring across the gap

### Tools to bring

You need two tools besides the release files. A fresh machine inside the gap will not have them, so download them on the connected machine and carry them across with the rest:

- `cosign` checks our signatures, on both sides of the gap. It is a single static binary: download it for each machine's platform from [sigstore/cosign releases](https://github.com/sigstore/cosign/releases). Without it, `sha256sum -c` proves only that the archive matches the checksums file you carried in beside it. The signature is what ties that file to us.
- `jq` reads the JSON files you carry, inside the gap.

### Copy-paste: the whole set, on the connected machine

This puts what you need in the current directory. Before you run it, edit the `BIN` and `PLATFORM` lines in the block: `BIN=fscache-fips` for the FIPS build, `PLATFORM=linux_arm64` for an arm64 server.

```sh
if [ -z "${VERSION:-}" ]; then
  VERSION=$(curl -fsSL https://api.github.com/repos/fosterstack/cache/releases/latest \
              | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')
fi
: "${VERSION:?could not read the latest release. Set VERSION=X.Y.Z, without the v, from https://github.com/fosterstack/cache/releases, then run this block again}"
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

### The full list

From the release page (`https://github.com/fosterstack/cache/releases/tag/vX.Y.Z`), download:

- The archive for your platform: see the [supported platforms table](install.md#supported-platforms) for the file name, for example `fscache_X.Y.Z_linux_amd64.tar.gz`, or `fscache-fips_X.Y.Z_linux_amd64.tar.gz` for the FIPS build.
- `checksums.txt` and `checksums.txt.bundle` (the signature over the checksums file).
- The files that let you check all of this again on the disconnected side, with our public key alone. [Verify again inside the gap](#verify-again-inside-the-gap) uses them:
  - `release.rsa.pub`, the release key (downloaded by step 1 above).
  - `release-key-root.pub`, the root key.
  - `release-key-manifest.json` and `release-key-manifest.sig`, the manifest that names the release key and its signature. The root key vouches for the release key by signing this manifest.
  - `digests.json`. It lists each image's digest, for step 3 inside the gap.

  You already have `release.rsa.pub`. Fetch the other four files on the connected machine:

    ```sh
    curl -fsSLO "https://raw.githubusercontent.com/fosterstack/cache/v${VERSION}/.github/policy/release-key-root.pub"
    curl -fsSLO "${BASE}/release-key-manifest.json"
    curl -fsSLO "${BASE}/release-key-manifest.sig"
    curl -fsSLO "${BASE}/digests.json"
    ```

- To run the container instead of the binary, bring the image with its signatures. Save it on the connected machine, with `cosign` available:

  ```sh
  cosign save --dir "fscache-${VERSION}-signed" "ghcr.io/fosterstack/cache:v${VERSION}"
  # or, with the FIPS variant:
  cosign save --dir "fscache-${VERSION}-fips-signed" "ghcr.io/fosterstack/cache:v${VERSION}-fips"
  ```

  Carry the whole directory. It holds the image for both `linux/amd64` and `linux/arm64`, and the signature that lets you check the image inside the gap. You also need a container registry inside the gap to load it into; any registry will do.

  Without a registry inside the gap, you can carry a tarball instead and use it with `docker load` below. Make it with crane, Google's command-line tool for container registries ([go-containerregistry](https://github.com/google/go-containerregistry)). The tarball holds the image only, with no signature, so check the image before the transfer with the `cosign verify` command in [Verify a release](verify-release.md#2-image-signatures).

  ```sh
  # On the connected machine, with crane available:
  crane pull "ghcr.io/fosterstack/cache:v${VERSION}" "fscache-${VERSION}.tar"
  # or, with the FIPS variant:
  crane pull "ghcr.io/fosterstack/cache:v${VERSION}-fips" "fscache-${VERSION}-fips.tar"
  ```

  Images cover `linux/amd64` and `linux/arm64`. `crane pull` takes the one for the machine you run it on, so pull on a host with the destination architecture, or pass `--platform`:

  ```sh
  crane pull --platform linux/arm64 "ghcr.io/fosterstack/cache:v${VERSION}" "fscache-${VERSION}.tar"
  ```

Move the files across by whatever method your environment allows.

## Verify on the connected side, before the transfer

To verify an image tarball, check the image before you export it, while you still have registry access, with the commands in [Verify a release](verify-release.md).

Then check again on the disconnected side, after the transfer: [Verify again inside the gap](#verify-again-inside-the-gap).

## Verify again inside the gap

These checks need no network: they use our public key alone, with the files you carried across. They skip one check that [Verify a release](verify-release.md) does when connected: the lookup in Rekor, the public log every signature of ours is written to.

Run them in the folder that holds the files you carried across. First set the same values you used on the connected machine. `VERSION` is the release number without the `v`:

```sh
cd /path/to/the/carried/files
VERSION=X.Y.Z
PLATFORM=linux_amd64   # or linux_arm64
BIN=fscache            # or fscache-fips for the FIPS build
```

### 1. Check the release key

```sh
cosign verify-blob --key release-key-root.pub --signature release-key-manifest.sig --insecure-ignore-tlog release-key-manifest.json
jq -r .public_key release-key-manifest.json > release.rsa.pub
```

The second command writes over the `release.rsa.pub` you carried across, on purpose: from here on you check with the release key taken from the manifest the root key signed.

Run the second command only if the first prints `Verified OK`. Then check the dates in `release-key-manifest.json` (`jq '{valid_from, valid_to}' release-key-manifest.json` prints them). This machine's clock must be at or after `valid_from` and before `valid_to`. A manifest with no `valid_to` has no end date.

### 2. Check the binary archive

```sh
cosign verify-blob --key release.rsa.pub --bundle checksums.txt.bundle --insecure-ignore-tlog checksums.txt
LINE=$(awk -v name="${BIN}_${VERSION}_${PLATFORM}.tar.gz" '$2 == name { print; found = 1 } END { exit !found }' checksums.txt) && echo "$LINE" | sha256sum -c -
```

Expect `Verified OK`, then `OK` for your archive.

### 3. Check the container image

Load the saved image into your registry, then check it there. This example uses a registry on this machine at `127.0.0.1:5000`; use the address of yours. Do the same for the FIPS image, with the directory `fscache-${VERSION}-fips-signed` and the tag `v${VERSION}-fips`.

```sh
cosign load --dir "fscache-${VERSION}-signed" "127.0.0.1:5000/fscache:v${VERSION}"
cosign verify --key release.rsa.pub --insecure-ignore-tlog "127.0.0.1:5000/fscache:v${VERSION}"
```

A good result prints the image's digest, the `sha256:` value in the `docker-manifest-digest` field of cosign's output. It must equal the `image-production` value in the carried `digests.json` (`image-fips` for the FIPS image). A wrong key or a changed image fails with `no matching signatures`.

To run the container from your registry, use the `docker run` command of [Install: container tarball](#install-container-tarball) below. Skip its `docker load`, and use your registry's image name (here `127.0.0.1:5000/fscache:v${VERSION}`) in place of `ghcr.io/fosterstack/cache:v${VERSION}`.

## Install: bare binary

Follow [Install](install.md#install) from the `tar xzf` step, since you already have the archive, and use the [systemd unit](install.md#run-it-as-a-service-systemd) from the same page.

## Install: container tarball

```sh
# Docker
docker load -i "fscache-${VERSION}.tar"    # prints: Loaded image: ghcr.io/fosterstack/cache:v<version>
docker run -d --name fscache -p 127.0.0.1:8080:8080 -v fscache-data:/home/nonroot "ghcr.io/fosterstack/cache:v${VERSION}"
```

The port is open to this machine only. To serve other machines, publish the port on every interface (`-p 8080:8080`) and set `FSCACHE_USERNAME` and `FSCACHE_PASSWORD`, with a password you choose: add `-e FSCACHE_USERNAME=<user> -e FSCACHE_PASSWORD=<password>` to the `docker run` command. [One-command Docker deploy](docker-deploy.md) explains the volume path and the compose form.

## Ongoing operation without connectivity

- The server makes no outbound network calls. Normal operation needs only the traffic of your own build tools.
- Updates are a manual import: there is no automatic update check. To update, repeat this page for the new version. Follow new releases and security advisories through whatever channel your environment allows, such as the GitHub releases feed.
- If whoever reviews your security wants our vulnerability (CVE) status inside the gap, bring the release's three VEX files across with the binary. A VEX file says, for each known CVE, whether it affects FosterStack Cache. The three files are `fosterstack-cache.openvex.json`, `fosterstack-cache-vX.Y.Z.inspector-filters.json` and `fosterstack-cache-vX.Y.Z.csaf.json`. Bring [Scanning FosterStack in your compliance pipeline](scanning.md) too: it says which scanner reads which file.

## FIPS build note

The `-fips` variant is the same source as the standard build, built with Go's FIPS 140-3 cryptographic module (the `GOFIPS140=v1.0.0` <!-- pinned: upstream -->build setting). The steps on this page are the same for it, with the `-fips` names. It is built for `linux/amd64` and `linux/arm64` and is a free download like every other artifact.

It announces itself at startup, which helps in an air gap where you cannot check a registry afterward:

```json
{"msg":"fscache: starting","fips140":"active (Go validated module ..., CMVP cert #5247)", ...}
```

The server prints this line to its output: your terminal, `journalctl -u fscache` under systemd, or `docker logs` for the container.
