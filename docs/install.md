# Install FosterStack Cache

The server is a single static binary. It has no runtime dependencies: there is
nothing to install with `apt-get`, and it fetches nothing at startup. (It is
built with `CGO_ENABLED=0`.) To install it, download the archive for your
platform, verify it, and run it.

Prefer containers? See [One-command Docker deploy](docker-deploy.md) or
[Deploying on Kubernetes](kubernetes.md).

Is your network air-gapped (no internet access)? Start here, then read
[Installing on disconnected networks](offline-install.md). It covers how to
move the files in and how to verify them offline.

## Supported platforms

Every release builds both platforms in the table, from the same source, in the
same CI run. From v0.3.0 the release carries Linux archives only. <!-- pinned: historical -->
It has no macOS binary and no darwin archive on the release page. Releases before v0.3.0 <!-- pinned: historical -->
had one.

| Platform | Archive | Notes |
|---|---|---|
| `linux/amd64` | `fscache_X.Y.Z_linux_amd64.tar.gz` | The usual CI runner |
| `linux/arm64` | `fscache_X.Y.Z_linux_arm64.tar.gz` | AWS Graviton, Ampere, Raspberry Pi 4/5 |

**FIPS builds are Linux-only**: `fscache-fips_X.Y.Z_linux_amd64.tar.gz` and
`fscache-fips_X.Y.Z_linux_arm64.tar.gz`. The `-fips` variant is the same
source, built with `GOFIPS140=v1.0.0` <!-- pinned: upstream -->. That setting selects Go's
FIPS 140-3 validated cryptographic module (CMVP certificate #5247). There is no FIPS build for any platform other than Linux.

The FIPS build reports itself at startup, so you can see it rather than take it
on trust:

```json
{"msg":"fscache: starting","fips140":"active (Go validated module ..., CMVP cert #5247)", ...}
```

Standard builds report `"fips140":"off"`.

`/statusz` carries the same information as two fields: `fips140` (a boolean)
and `fips140_note` (the same text, with the module version in it).

If you run a standard build with `GODEBUG=fips140=on`, it does not claim the
certificate. The note then reads `active (fips140 mode forced at runtime; not
the validated-module build)`.

An assessor can confirm which build is running from the process log and the
install path. They do not need access to your build pipeline.

**Container images are multi-arch** (`linux/amd64` and `linux/arm64`), so
`docker pull` picks the right one for you, including on Apple Silicon and
Graviton. See
[docker-deploy.md](docker-deploy.md#platforms-and-multi-arch-images).

**The container images carry no CA certificate bundle.** The server makes no
outbound connection and verifies no certificate. For HTTPS it uses the
certificate and key you give it ([docker-deploy.md](docker-deploy.md)).

**macOS and Windows are not built.** On a Mac, run the container image
(Docker Desktop pulls `linux/arm64` on Apple Silicon).

**Windows is not planned.** If you
develop on Windows, run the server under WSL2. That is `linux/amd64`.

## Which archive do I need?

```sh
# Prints e.g. "linux_arm64" — the exact string in the archive name.
echo "$(uname -s | tr '[:upper:]' '[:lower:]')_$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
```

`uname -m` reports `aarch64` on 64-bit ARM Linux and `x86_64` on Intel or AMD.
If the command prints `darwin_...`, you are on a Mac. There is no archive for
it, so use the container image.

## Install

```sh
# Resolve the current release — anonymous, no gh auth needed.
VERSION=$(curl -fsSL https://api.github.com/repos/fosterstack/cache/releases/latest \
            | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')

PLATFORM=linux_amd64   # or the output of the command above
BIN=fscache            # use fscache-fips for the FIPS build (Linux only)

curl -fsSLO "https://github.com/fosterstack/cache/releases/download/v${VERSION}/${BIN}_${VERSION}_${PLATFORM}.tar.gz"
tar xzf "${BIN}_${VERSION}_${PLATFORM}.tar.gz"
sudo install -m 0755 "${BIN}" "/usr/local/bin/${BIN}"

FSCACHE_ADDR=127.0.0.1:8080 "${BIN}" &       # listens on this machine only
curl -fsS localhost:8080/healthz             # -> ok
```

To serve other machines, set `FSCACHE_USERNAME` and `FSCACHE_PASSWORD` first: see [docker-deploy.md](docker-deploy.md).

`BIN` carries through the shell commands in this section and the next one, "Verify what
you downloaded"; the systemd unit names its binary itself, so for the FIPS build you
edit its `ExecStart` as described there. The source build below uses `fscache` in its
own command.

The FIPS build keeps `-fips` in its filename, its install path and its process
name on purpose. That way you can see which build is running in `ps`, in the
unit file, and to anyone auditing the host. You don't have to dig it out of logs.

Then point your build tool at it: [Gradle setup](gradle.md) ·
[Maven setup](maven.md).

To move to another version later, see [upgrading and pinning](upgrading.md).

## Verify what you downloaded

Do this before you install it, not after. Every release ships a
`checksums.txt` that lists a checksum for each of the four archives. It also
ships a signature bundle for that file, signed with our release key:

```sh
curl -fsSLO "https://github.com/fosterstack/cache/releases/download/v${VERSION}/checksums.txt"
curl -fsSLO "https://github.com/fosterstack/cache/releases/download/v${VERSION}/checksums.txt.bundle"
curl -fsSLO "https://raw.githubusercontent.com/fosterstack/cache/v${VERSION}/build/keys/release.rsa.pub"

cosign verify-blob --key release.rsa.pub --bundle checksums.txt.bundle checksums.txt

LINE=$(awk -v name="${BIN}_${VERSION}_${PLATFORM}.tar.gz" '$2 == name { print; found = 1 } END { exit !found }' checksums.txt) && echo "$LINE" | sha256sum -c -
```

The signature proves that we signed the checksums file with our release key. The checksums in that file then cover every archive.

To check that this key is the one the release names, follow [Check the release key](verify-key.md).

Releases before v0.3.0 carry a short-lived certificate instead of a key. For v0.2.x it names the `stage-promote.yml` workflow at the release tag (for v0.1.0, see [Verify our images](verify-images.md)): <!-- pinned: historical -->

```sh
cosign verify-blob \
  --bundle checksums.txt.bundle \
  --certificate-identity="https://github.com/fosterstack/cache/.github/workflows/stage-promote.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer='https://token.actions.githubusercontent.com' \
  checksums.txt
```

For more detail, including image signatures and SLSA provenance (the signed
record of how an image was built), see
[Verify our images](verify-images.md).

## Run it as a service (systemd)

If the unit fails with `status=203/EXEC`, `ExecStart` points at a path that does
not exist. This is almost always the FIPS build installed as `fscache-fips`
while the unit still names `fscache`. The two must match.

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

Save as `/etc/systemd/system/fscache.service`, then:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now fscache
systemctl status fscache
```

With `DynamicUser=yes` and `StateDirectory=fscache`, systemd creates an
unprivileged user and `/var/lib/fscache` for you. You don't run `useradd`, and
the data directory has the correct file ownership on first start.

Set `FSCACHE_MAX_BYTES` to the size at which you want eviction to start, and
make the disk bigger than that. See [Sizing](docker-deploy.md#sizing) for the
numbers.

## Configuration

You configure the server with environment variables. The full table, with
defaults, is in the [README](../README.md#build-and-run-from-source).

## Build from source

```sh
git clone https://github.com/fosterstack/cache.git
cd cache
CGO_ENABLED=0 go build -o fscache ./cmd/fscache
```

A build from source is not a released artifact. Only this repo's CI builds
releases (see [`RELEASING.md`](../RELEASING.md)), and the signatures and
provenance vouch for those builds.
