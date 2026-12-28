# FosterStack Cache

We build tools that help you secure your build pipeline, and make it run faster. We started with the build cache.

[![CI](https://github.com/fosterstack/cache/actions/workflows/ci.yml/badge.svg)](https://github.com/fosterstack/cache/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/fosterstack/cache/badge)](https://scorecard.dev/viewer/?uri=github.com/fosterstack/cache)
[![Latest release](https://img.shields.io/github/v/release/fosterstack/cache?sort=semver)](https://github.com/fosterstack/cache/releases/latest)

[FosterStack](https://www.fosterstack.com) Cache is a self-hosted, drop-in remote build cache for **Gradle**. Your builds reuse outputs that another build already produced instead of building them again, so they run faster. It also works with **Maven**, through the Apache Maven Build Cache Extension, and with **Android** builds, which use Gradle.

A build cache feeds what it stores straight into your builds, so it should be one you can trust. FosterStack Cache ships as a single static binary or a minimal container image, it is MIT-licensed, and it is built to run inside a secured boundary; see [Security and privacy](#security-and-privacy).

Moving off Build Cache Node? See [Migrate off Build Cache Node in 30 minutes](docs/migrate-from-bcn.md).

## Quickstart (Docker)

For a first look, run `:latest`. Put a password of your own in place of `change-me`:

```sh
docker run -d -p 127.0.0.1:8080:8080 \
  -e FSCACHE_USERNAME=gradle -e FSCACHE_PASSWORD=change-me \
  ghcr.io/fosterstack/cache:latest
curl localhost:8080/healthz   # -> ok
```

Your build tools send this login with every request. The server does not start without a login. To try it on your own machine with no login at all, replace the two `-e` settings with `-e FSCACHE_ANONYMOUS_LEVEL=readwrite`; anyone who can reach the port can then read and write the cache.

For anything more, pin a version instead of `:latest`:

```sh
docker run -d -p 127.0.0.1:8080:8080 \
  -e FSCACHE_USERNAME=gradle -e FSCACHE_PASSWORD=change-me \
  ghcr.io/fosterstack/cache:vX.Y.Z
curl localhost:8080/healthz   # -> ok
```

The port is open to this machine only. To serve other machines, turn on HTTPS first, so the password does not cross the network in the clear: see [One-command Docker deploy](docs/docker-deploy.md).

Replace `vX.Y.Z` with a version number. The badge above shows the current version. To pin by digest, see [Upgrading and pinning](docs/upgrading.md).

The same images, with the same digests, are also at `docker.io/fosterstack/cache`. GHCR is the main home. If Docker Hub's pull limits block you, sign in or pull from GHCR.

That's the whole install. There is no registration, no waitlist and no license key. Pull, run, and point your build tool at it.

### Next: a real setup

1. **HTTPS and logins.** [Docker with HTTPS and Basic Auth](docs/docker-deploy.md#a-slightly-more-real-deployment-docker-compose), and [trying it out without HTTPS](docs/gradle.md#3-trying-it-out-without-tls).
2. **Gradle.** [Gradle setup](docs/gradle.md).
3. **Maven.** [Maven setup](docs/maven.md).
4. **Behind a company proxy.** [Gradle and Maven behind a company proxy](docs/client-proxy.md).
5. **A disconnected (air-gapped) network.** [Installing on disconnected networks](docs/offline-install.md).

You can check every release yourself, with no account:

- We sign each image with our release signing key, a key held in a cloud key service, and record each signature in Rekor, a public log.
- We sign a checksums file that covers every binary archive.
- We sign a provenance statement, a record of how the images were built that names each image by its digest (the hash that identifies the exact image).

[Verifying a release][releasing-verify] has the commands.

**Website:** [fosterstack.com](https://fosterstack.com)

[releasing-verify]: docs/verify-release.md

## Why this exists

Teams that run the free, standalone build cache node for open-source Gradle need a maintained replacement they can drop in. FosterStack Cache is one server that speaks two protocols over the same core:

- **Gradle.** It speaks Gradle's documented [`HttpBuildCache`][gradle-http] protocol: plain `GET` and `PUT` over HTTP.
- **Maven.** It speaks the remote HTTP mode of the [Apache Maven Build Cache Extension][maven-cache]: `GET`, `PUT` and `HEAD`.

[gradle-http]: https://docs.gradle.org/current/userguide/build_cache.html#sec:build_cache_configure_remote
[maven-cache]: https://maven.apache.org/extensions/maven-build-cache-extension/

## What you get, and what you don't yet

- **The cache server.** It stores entries on the filesystem under the keys your build tool sends, indexes them in a `bbolt` database, and evicts the least recently used entries when it reaches its size cap. Clients log in with HTTP Basic Auth. Prometheus metrics are at `/metrics` and a health check is at `/healthz`.
- **Signed images and archives.** Production and `-fips` container images on GHCR, plus Linux binaries and a signed checksums file.
- **Deployment guides.** [Install](docs/install.md) (binaries and systemd), [Docker](docs/docker-deploy.md), [Kubernetes](docs/kubernetes.md), [Gradle](docs/gradle.md), [Maven](docs/maven.md) and [disconnected networks](docs/offline-install.md).

**Not yet:**

- **A Helm chart.** On Kubernetes you apply the plain manifests in [docs/kubernetes.md](docs/kubernetes.md).
- **The paid tiers.** Single sign-on, high-availability replication and compliance support are described but not sold, and none of them is built. Everything in this repository is the free MIT core ([`LICENSE`](LICENSE)). We hold nothing back from the free tier for security: the SBOMs (lists of what is inside each image), provenance, signatures, VEX statements (our statements on whether a known vulnerability affects an image) and the FIPS 140-3 module certificate number are public with every release. The FIPS image is free.

We track the roadmap in this repository's issues, where you can also argue with it. There are no published dates.

## Supported platforms

| Artifact | Platforms |
|---|---|
| Binaries (`fscache`) | `linux/amd64`, `linux/arm64` |
| FIPS binaries (`fscache-fips`) | `linux/amd64`, `linux/arm64` |
| Container images (production, `-fips`) | multi-arch: `linux/amd64` + `linux/arm64` |

There are no macOS or Windows binaries, because this is a server that runs next to your CI runners. On a Mac, run the container image: `docker pull` picks the right architecture by itself on Apple Silicon and Graviton. To develop on Windows, use WSL2. For which archive to download and a systemd unit, see [docs/install.md](docs/install.md).

### Image variants

| Tag | Use |
|---|---|
| `vX.Y.Z` | Production |
| `vX.Y.Z-fips` | Production with the FIPS 140-3 validated Go cryptographic module ([details](docs/fips.md)) |

Both images hold only the `fscache` binary and the few packages it needs (base layout, time zone data). There is no base image, no CA certificate bundle, no shell to exec into and no package manager. There is no debug image. The server can't verify any outside certificate; it serves HTTPS from the certificate and key you give it. To troubleshoot, attach a second container ([below](#debugging-a-running-container)). More in [the image tags](docs/docker-deploy.md#platforms-and-multi-arch-images).

The `-fips` build uses the Go Cryptographic Module, validated under CMVP certificate #5581. CMVP is the US and Canadian government program that tests cryptographic modules. Our base operating system, Wolfi, is not a platform the certificate names, so how far the validation reaches on our images is a question [docs/fips.md](docs/fips.md) answers in full.

## Debugging a running container

Because the images have no shell, you attach a second container that carries the tools. Pin the tool image by digest in anything you automate.

**Kubernetes.** An ephemeral debug container joins the running pod:

```sh
kubectl debug -it <pod> --image=busybox:1.37 --target=<container> -- sh
# inside it:
wget -qO- http://127.0.0.1:8080/healthz
```

The pod's network is shared, so `127.0.0.1:8080` is the cache. The debug container runs with the pod's security context, which in our [Deployment](docs/kubernetes.md) is non-root, so it can't install packages. Bring an image that already has what you need.

**Docker.** Start a tools container that shares the cache container's network and process namespaces. This works on any Docker, with no paid Docker plan and no sign-in:

```sh
docker run --rm -it --network=container:<name> --pid=container:<name> \
  busybox:1.37 sh
# inside it: wget -qO- http://127.0.0.1:8080/healthz, then ps
```

To read the server's files from that container, add `--cap-add SYS_PTRACE` and look under `/proc/1/root`. The [full steps](docs/docker-deploy.md#troubleshooting-without-a-shell-in-the-image) show how.

If you use Docker Desktop, `docker debug <container>` opens a shell in an attached toolbox. [Troubleshooting without a shell](docs/docker-deploy.md#troubleshooting-without-a-shell-in-the-image) has more.

## Build and run from source

The data directory, `./data` by default, must be on a case-sensitive filesystem, and a Mac's usual disk isn't one. On a Mac, add a volume named `fscache` in Disk Utility with the format `APFS (Case-sensitive)`, and put `FSCACHE_DATA_DIR=/Volumes/fscache/data` in front of `./fscache` in the last command.

Put a password of your own in place of `change-me`. This server listens on this machine only:

```sh
git clone https://github.com/fosterstack/cache.git
cd cache
CGO_ENABLED=0 go build -o fscache ./cmd/fscache
FSCACHE_ADDR=127.0.0.1:8080 FSCACHE_USERNAME=gradle FSCACHE_PASSWORD=change-me ./fscache
```

You configure the server with environment variables; it has no flags.

| Variable | Default | Meaning |
|---|---|---|
| `FSCACHE_ADDR` | `:8080` | Listen address |
| `FSCACHE_DATA_DIR` | `./data` | Where blobs and the metadata index live |
| `FSCACHE_MAX_BYTES` | `0` (unbounded) | Size cap; oldest-unused entries evicted first |
| `FSCACHE_USERNAME` / `FSCACHE_PASSWORD` | unset | The login (HTTP Basic Auth), required together. With no login and `FSCACHE_ANONYMOUS_LEVEL` at `none`, the server does not start |
| `FSCACHE_ANONYMOUS_LEVEL` | `none` | What a request with no login may do. `none`: nothing. `read`: download entries; uploads, `/statusz` and the landing page need the login. `readwrite`: everything, and the server logs a warning at every start. Any other value stops the start |
| `FSCACHE_RO_USERNAME` / `FSCACHE_RO_PASSWORD` | unset | Optional read-only pair: `GET`/`HEAD` only, writes get 403. Requires the read-write pair; usernames must differ |
| `FSCACHE_MAX_BODY_BYTES` | `1073741824` (1 GiB) | Max accepted blob size per `PUT` |
| `FSCACHE_MAX_CONCURRENT_UPLOADS` | `32` (`0` disables the bound) | Max `PUT`s in flight; the request past the limit gets `429` with `Retry-After` and stores nothing |
| `FSCACHE_TLS_CERT` / `FSCACHE_TLS_KEY` | unset (plain HTTP) | PEM certificate file (it may hold the chain) and its private key file, required together. When both are set the server serves HTTPS only, on `FSCACHE_ADDR`, with TLS 1.2 as the minimum version; HTTP/2 is not offered. Each file may be at most 1 MiB. The files are read only at startup: replace them, then restart |
| `FSCACHE_TLS_POST_QUANTUM_ONLY` | unset (off) | `1` accepts only TLS 1.3 connections that use a hybrid post-quantum key exchange; needs `FSCACHE_TLS_CERT` / `FSCACHE_TLS_KEY`. See [Post-quantum key exchange only](docs/post-quantum.md) |

The server ignores a variable that starts with `FSCACHE_` and isn't in this table. It logs one `WARN` line naming the variable (never its value), with a `did_you_mean` hint if the name is close to a real one, and starts anyway.

To point Gradle or Maven at the server, see [Gradle setup](docs/gradle.md) and [Maven setup](docs/maven.md).

## Security and privacy

FosterStack Cache is built to run inside your secured boundary. The package and image build steps run with the network cut, and every build step is recorded and signed as it runs. The image is built from a minimal set of Wolfi packages and has no shell. Five vulnerability scanners check the images of our latest release every day. We check each finding against our code. The fix, or a VEX statement that says why our image is not affected, ships in a patch release. FIPS 140-3 images are available. [Read the full list](https://fosterstack.com/everything-we-do-for-security/).

To report a vulnerability or read our security policies, see [SECURITY.md](SECURITY.md).

## Documentation

- [Gradle setup](docs/gradle.md) · [Android builds](docs/android.md) · [Maven setup](docs/maven.md) · [Behind a company proxy](docs/client-proxy.md)
- [Migrate off Build Cache Node in 30 minutes](docs/migrate-from-bcn.md)
- [Install](docs/install.md) · [Docker](docs/docker-deploy.md) · [Kubernetes](docs/kubernetes.md) · [Disconnected networks](docs/offline-install.md) · [Upgrading](docs/upgrading.md)
- [Verify a release](docs/verify-release.md) · [Using our VEX](docs/using-our-vex.md) · [FIPS 140-3](docs/fips.md) · [Post-quantum key exchange only](docs/post-quantum.md) · [Scanning FosterStack in your compliance pipeline](docs/scanning.md)
- [What each requirement promises and the evidence for it](docs/quality/traceability.md)
- [Patch releases](docs/patch-releases.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## License

MIT. See [`LICENSE`](LICENSE).
