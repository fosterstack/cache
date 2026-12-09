# Install FosterStack Cache

FosterStack Cache is a remote build cache server for Gradle and Maven. The server is one static binary with no runtime dependencies. You download the archive for your platform, verify it and run it.

The steps on this page download from GitHub, so the machine you install from needs internet access. The server itself needs none: it fetches nothing at startup or while it runs.

For containers, see [One-command Docker deploy](docker-deploy.md) or [Deploying on Kubernetes](kubernetes.md). If the server's network has no internet access, follow [Installing on disconnected networks](offline-install.md). It says what to download on a connected machine and carry across.

## Supported platforms

Releases carry Linux archives only. There is no macOS or Windows binary.

| Platform | Archive | Notes |
|---|---|---|
| `linux/amd64` | `fscache_X.Y.Z_linux_amd64.tar.gz` | The usual CI runner |
| `linux/arm64` | `fscache_X.Y.Z_linux_arm64.tar.gz` | AWS Graviton, Ampere, Raspberry Pi 4/5 |

The FIPS build comes in the same two platforms as `fscache-fips_X.Y.Z_linux_amd64.tar.gz` and `fscache-fips_X.Y.Z_linux_arm64.tar.gz`. It is the same source, built with `GOFIPS140=v1.0.0` <!-- pinned: upstream -->, which selects Go's FIPS 140-3 validated cryptographic module (CMVP certificate #5247).

The FIPS build reports itself at startup, so you can see it rather than take it
on trust:

```json
{"msg":"fscache: starting","fips140":"active (Go validated module ..., CMVP cert #5247)", ...}
```

Standard builds report `"fips140":"off"`.

The server prints this line to your terminal, or to the journal (`journalctl -u fscache`) when it runs as the systemd service below.

The status page `/statusz` carries the same information as two fields: `fips140` (a boolean)
and `fips140_note` (the same text, with the module version in it). On the server itself it is at `http://127.0.0.1:8080/statusz`. If you set a username and password, add them with `curl -u`.

If you run a standard build with `GODEBUG=fips140=on`, it does not claim the
certificate. The note then reads `active (fips140 mode forced at runtime; not
the validated-module build)`.

An assessor can confirm which build is running from the process log and the install path, without access to your build pipeline.

**Container images** (`ghcr.io/fosterstack/cache`) cover `linux/amd64` and `linux/arm64`, so `docker pull` picks the right one, including on Apple Silicon and Graviton ([details](docker-deploy.md#platforms-and-multi-arch-images)).

**On a Mac or Windows machine,** run the container image (on Windows, you can also run the Linux binary under WSL2).

## Which archive do I need?

```sh
# Prints e.g. "linux_arm64" — the exact string in the archive name.
echo "$(uname -s | tr '[:upper:]' '[:lower:]')_$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
```

If the command prints `darwin_...`, you are on a Mac. There is no archive for it, so use the container image.

## Install

```sh
# Look up the latest release, unless you set VERSION yourself. No GitHub login needed.
if [ -z "${VERSION:-}" ]; then
  VERSION=$(curl -fsSL https://api.github.com/repos/fosterstack/cache/releases/latest \
              | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')
fi
: "${VERSION:?could not read the latest release. Set VERSION=X.Y.Z, without the v, from https://github.com/fosterstack/cache/releases, then run this block again}"

PLATFORM=linux_amd64   # or the output of the command above
BIN=fscache            # use fscache-fips for the FIPS build

curl -fsSLO "https://github.com/fosterstack/cache/releases/download/v${VERSION}/${BIN}_${VERSION}_${PLATFORM}.tar.gz"
tar xzf "${BIN}_${VERSION}_${PLATFORM}.tar.gz"
sudo install -m 0755 "${BIN}" "/usr/local/bin/${BIN}"

FSCACHE_ADDR=127.0.0.1:8080 "${BIN}" &       # listens on this machine only
curl -fsS localhost:8080/healthz             # -> ok
```

To serve other machines, change two settings. Set `FSCACHE_ADDR=:8080`, so the server listens on every network interface and not on 127.0.0.1 alone. Set `FSCACHE_USERNAME` and `FSCACHE_PASSWORD` too, with a password you choose, so only builds that know them can use the cache. Set all three the way `FSCACHE_ADDR` is set above: in front of the binary on its command line, or as `Environment=` lines in the systemd unit below. [One-command Docker deploy](docker-deploy.md) says more about these settings.

`BIN` carries through this section and the next. The systemd unit names its binary itself, so for the FIPS build you edit its `ExecStart`.

The FIPS build keeps `-fips` in its file name, install path and process name, so you can see which build is running in `ps`, in the unit file and on a host audit.

Then point your build tool at it: [Gradle setup](gradle.md) ·
[Maven setup](maven.md).

To move to another version later, see [upgrading and pinning](upgrading.md).

## Verify what you downloaded

Do this before you install. Every release has a `checksums.txt` that lists a checksum for every archive, and a signature bundle for that file made with our release key. To check the signature you need `cosign`, the tool that checks our signatures: download it from [sigstore/cosign releases](https://github.com/sigstore/cosign/releases).

```sh
curl -fsSLO "https://github.com/fosterstack/cache/releases/download/v${VERSION}/checksums.txt"
curl -fsSLO "https://github.com/fosterstack/cache/releases/download/v${VERSION}/checksums.txt.bundle"
curl -fsSLO "https://raw.githubusercontent.com/fosterstack/cache/v${VERSION}/build/keys/release.rsa.pub"

cosign verify-blob --key release.rsa.pub --bundle checksums.txt.bundle checksums.txt

LINE=$(awk -v name="${BIN}_${VERSION}_${PLATFORM}.tar.gz" '$2 == name { print; found = 1 } END { exit !found }' checksums.txt) && echo "$LINE" | sha256sum -c -
```

The signature shows that we signed the checksums file, and the checksums cover every archive.

To check that this key is the one the release names, follow [Check the release key](verify-key.md).

For image signatures and SLSA provenance (the signed record of how an image was built), see [Verify a release](verify-release.md).

## Run it as a service (systemd)

```ini
[Unit]
Description=FosterStack Cache
After=network.target

[Service]
# fscache-fips for the FIPS build: must match what you installed
ExecStart=/usr/local/bin/fscache
Environment=FSCACHE_ADDR=127.0.0.1:8080
Environment=FSCACHE_DATA_DIR=/var/lib/fscache
Environment=FSCACHE_MAX_BYTES=53687091200
DynamicUser=yes
StateDirectory=fscache
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes

[Install]
WantedBy=multi-user.target
```

The unit's `ExecStart` must name the binary you installed. If the unit fails with `status=203/EXEC`, they do not match, usually because you installed `fscache-fips` and the unit still says `fscache`.

Save as `/etc/systemd/system/fscache.service`. If the server you started under Install still runs, stop it first, because the service needs the same port 8080. Then start the service:

```sh
pkill -x fscache    # stops the test server; use fscache-fips for the FIPS build
sudo systemctl daemon-reload
sudo systemctl enable --now fscache
systemctl status fscache
```

With `DynamicUser=yes` and `StateDirectory=fscache`, systemd creates an unprivileged user and `/var/lib/fscache` with the right ownership, so you do not run `useradd`.

The example sets `FSCACHE_MAX_BYTES` to 53687091200 bytes, which is 50 GiB. Set it to the size where eviction should start, and give the disk about 20% more than that. See [Sizing](docker-deploy.md#sizing).

## Configuration

You configure the server with environment variables. The full table is in the [README](../README.md#build-and-run-from-source).

## Build from source

Building from source needs Go 1.27.4 or newer, the version our `go.mod` names. <!-- pinned: upstream -->

```sh
git clone https://github.com/fosterstack/cache.git
cd cache
CGO_ENABLED=0 go build -o fscache ./cmd/fscache
```

A build from source is not a release: our signatures and provenance cover only releases built in CI.
