# One-command Docker deploy

## The one command

```sh
docker run -d --name fscache -p 127.0.0.1:8080:8080 -v fscache-data:/home/nonroot ghcr.io/fosterstack/cache:latest
```

The `127.0.0.1:` prefix keeps the port on this machine. A bare `-p 8080:8080` publishes to every interface, which on a cloud host gives anyone an unauthenticated cache you can write to. For a shared cache, use the compose example below, which turns on Basic Auth and TLS.

This gives you a working cache with a named volume that survives restarts. Point your build tool at it: [Gradle setup](gradle.md) or [Maven setup](maven.md).

Use `:latest` for a first look. For anything real, pin a version: see [upgrading and pinning](upgrading.md).

### Verify it is working

No Gradle project required. The cache protocol is a plain `GET`/`PUT` on the
request path, so `curl` exercises the whole round trip:

```sh
curl -s localhost:8080/healthz                                   # -> ok
curl -s -w '%{http_code}\n' -X PUT --data-binary 'hello' localhost:8080/testkey123   # -> 201
curl -s localhost:8080/testkey123                                # -> hello
docker volume inspect fscache-data                               # where the data lives
```

Getting the same bytes back from the third command proves the entry was written and served. These checks are for the one command. For the compose deployment, use [its checks](#check-the-compose-deployment).

A cache key is the path of the URL after the host, such as `/testkey123` above. Each part of the path between slashes uses only the characters `A-Za-z0-9._-`, and the path has no `/cache/` prefix. A key with a space or `/../` gets `400`.

The image has no shell, so you cannot `docker exec` into it. To look inside, see [Troubleshooting](#troubleshooting-without-a-shell-in-the-image).

**Why the volume mounts at `/home/nonroot`.** In the image, the server keeps its data in `/home/nonroot/data` unless you set `FSCACHE_DATA_DIR`. The server runs as user `65532`, and `/home/nonroot` belongs to that user. A new named volume takes the owner of the folder it is mounted on, so a volume at `/home/nonroot` is writable by the server. A new volume mounted anywhere else, `/data` included, is owned by root, and the server cannot write to it.

To use `/data`, run this block instead of the one command, not after it. If you already ran the one command, first remove its container and volume with the two commands under [plain docker](#resetting-the-cache). The block sets `FSCACHE_DATA_DIR=/data` and changes the volume's owner before the server starts:

```sh
docker volume create fscache-data
docker run --rm -v fscache-data:/data busybox:1.37 chown 65532:65532 /data
docker run -d --name fscache -p 127.0.0.1:8080:8080 -v fscache-data:/data \
  -e FSCACHE_DATA_DIR=/data ghcr.io/fosterstack/cache:latest
```

What the server writes to its log, including the startup line: [logging](logging.md).

## Sizing

The server uses little CPU, and tens of megabytes of memory when idle. The disk is what you size.

The cache cap is the most data the server keeps. You set it in bytes with `FSCACHE_MAX_BYTES`.

| | vCPU | RAM | Disk |
|---|---|---|---|
| **Absolute minimum** | 1 | 1 GB | cache cap + ~5 GB for OS/overhead |
| **Recommended start** (~5–20 devs + CI) | 1–2 | 2 GB | 25–50 GB SSD |
| **Larger CI farms** | 2–4 | 4–8 GB | cap + ~20% headroom |

Start from the recommended row. Size the disk from your cache cap plus about 20%: set `FSCACHE_MAX_BYTES` to the cap you want and give the volume more than that. The value is in bytes, so copy one of these:

| Cap | `FSCACHE_MAX_BYTES` |
|---|---|
| 10 GiB | `10737418240` |
| 20 GiB | `21474836480` |
| 50 GiB | `53687091200` |
| 100 GiB | `107374182400` |

A cap that is too small, such as `20971520` (20 MiB) instead of 20 GiB, causes constant eviction and a hit rate that never climbs. `/statusz` shows the parsed cap next to current usage, so check there. Leaving `FSCACHE_MAX_BYTES` at its default of `0` (no cap) on a small volume is the most common way to fill a disk.

After each write, the server deletes the least recently used entries until the cache is back under the cap. If deletes keep failing, for example on a read-only disk, the cache can stay over the cap and the server logs an error.

Uploads still in progress are not counted in the cap or in `/statusz`. Up to `FSCACHE_MAX_CONCURRENT_UPLOADS` uploads run at once (32 by default; `0` removes the limit). Each can be as large as `FSCACHE_MAX_BODY_BYTES` (1 GiB by default), or the cap if that is smaller. Together they can add their count times their size on top of the cap: 32 GiB with the defaults. On a small volume, lower either setting until that fits in the room you left above the cap.

At the larger end, the network matters more than the CPU. Put the server in the same region, ideally the same VPC, as the runners that use it.

**The server runs as uid 65532**, not root, and there is no shell to become root with. Whatever storage you attach must be writable by that uid: see the note above and [`securityContext`](kubernetes.md#securitycontext) on Kubernetes.

## A slightly more real deployment (docker-compose)

This is the shape for a shared cache. It listens on every interface so CI runners can reach it, so it needs a credential: a cache that anyone can write to can feed bytes into your builds. It also serves HTTPS, because over plain HTTP anyone on the network path can read the password and then write to your cache. Replace `vX.Y.Z` with the version you run. The [releases page](https://github.com/fosterstack/cache/releases) lists the versions.

```yaml
services:
  fscache:
    image: ghcr.io/fosterstack/cache:vX.Y.Z
    restart: unless-stopped
    ports:
      - "8080:8080"                    # all interfaces — which is why auth is on
    volumes:
      - fscache-data:/home/nonroot     # see "The one command" for why this path
      - /etc/fscache/tls:/etc/fscache/tls:ro   # your certificate and key
    environment:
      FSCACHE_TLS_CERT: /etc/fscache/tls/tls.crt
      FSCACHE_TLS_KEY: /etc/fscache/tls/tls.key
      FSCACHE_MAX_BYTES: "53687091200"   # 50 GiB — size to your CI volume
      FSCACHE_USERNAME: gradle
      FSCACHE_PASSWORD: change-me        # generate one: openssl rand -base64 24

volumes:
  fscache-data:
```

Save it as `docker-compose.yml` in a folder of its own. Put your certificate and key on the host as `/etc/fscache/tls/tls.crt` and `/etc/fscache/tls/tls.key`. The server reads the certificate and key as user 65532, so that user must be able to read both files. A key that only root can read stops the server at startup. Give both files to that user, then start the server from the folder that holds `docker-compose.yml`:

```sh
sudo chown 65532:65532 /etc/fscache/tls/tls.crt /etc/fscache/tls/tls.key
docker compose up -d
```

### Check the compose deployment

`HOST` is the name clients use to reach the server, the one in your certificate. `curl` asks for the password. If your certificate comes from a private CA, add `--cacert` and that CA's certificate file to each command.

```sh
curl -s https://HOST:8080/healthz                                # -> ok
curl -s -u gradle -w '%{http_code}\n' -X PUT --data-binary 'hello' https://HOST:8080/testkey123   # -> 201
curl -s -u gradle https://HOST:8080/testkey123                   # -> hello
```

The image has no shell, so the compose file has no `HEALTHCHECK`. Check `/healthz` from outside instead, with your platform's HTTP health check or `curl -f https://HOST:8080/healthz` from a runner.

`/healthz` checks liveness only: it says that the server is running. It never reports disk trouble. To hear about a full or read-only data directory, read the server's metrics at `/metrics` and alert on `fscache_store_writable`, `fscache_store_free_bytes` and `fscache_put_errors_total` (examples in [Kubernetes](kubernetes.md)).

## Configuration

You configure the server only with environment variables, and it reads them only when it starts. The full table, with defaults, is in the [README](../README.md#build-and-run-from-source).

Four settings need more than a table row:

- **Read-only credentials** — `FSCACHE_RO_USERNAME` / `FSCACHE_RO_PASSWORD`, an
  optional second pair that can read cache entries but not write them. Give
  it to consumers that should only read; a write from it gets `403`.
- **Upload concurrency** — `FSCACHE_MAX_CONCURRENT_UPLOADS` bounds PUTs in
  flight (default `32`; `0` disables the bound). The request past the limit
  gets `429` with a `Retry-After` header and stores nothing. Build clients
  treat that as a cache miss, so the build still succeeds.
- **Oversized entries are refused** — an entry larger than
  the whole cache cap (`FSCACHE_MAX_BYTES`) gets `413` with
  `X-FSCache-Reject: entry-exceeds-cache-cap`, and nothing is evicted to make
  room. The build carries on; that output is just not cached.
- **HTTPS from the server itself** — set `FSCACHE_TLS_CERT` to a PEM
  certificate file (it may hold the chain) and `FSCACHE_TLS_KEY` to its
  private key file. Set both or neither; both are unset by default. With both
  set, the server serves only HTTPS, with TLS 1.2 as the minimum version, and
  does not offer HTTP/2. It serves on `FSCACHE_ADDR`, the address and port
  the server listens on (`:8080` by default). A plain-HTTP request to that
  port gets `400`, and `/healthz` checks move to `https://`.

  Mount the files read-only, for example
  `-v /etc/fscache/tls:/etc/fscache/tls:ro` with
  `-e FSCACHE_TLS_CERT=/etc/fscache/tls/tls.crt -e FSCACHE_TLS_KEY=/etc/fscache/tls/tls.key`.
  Each file may be at most 1 MiB. The files are read only at startup, so
  restart the container after you replace them.

  You can also end TLS in a reverse proxy in front of the server. Then you
  need neither variable.

  If clients cannot connect over TLS, check from the client side:
  `openssl s_client -connect HOST:PORT -alpn http/1.1` (shows the certificate
  chain, the negotiated version and cipher, and the alert). The server does not
  log handshake failures at the default log level.

A bad numeric value stops the server at startup with a message that names the variable.

The server checks its settings before it touches the data directory. A bad or already-used `FSCACHE_ADDR` stops the start with a message naming the variable and the address, and leaves the data directory as it was.

After a crash, the server checks its files against its index before it serves. Builds that connect meanwhile wait, up to their read timeout, and are not refused. On Docker you have nothing to do: there is no probe here, so nothing restarts the container while the check runs. On Kubernetes the liveness probe can restart the pod during the check. Add the startup probe from [Kubernetes](kubernetes.md#startup-and-reconcile).

There is no settings page, no admin interface and no endpoint that purges the cache. The Basic Auth credentials sit on every CI runner and in every developer's `gradle.properties`. They let a client read and write cache entries, and nothing else: they cannot change how the server runs.

`/statusz` and the browser landing page sit behind Basic Auth when it is
enabled. `/healthz` and `/metrics` stay open, so liveness probes and Prometheus
scrapers need no credentials.

What the landing page and `/statusz` show: [status page](status-page.md).

## Resetting the cache

To reset the cache, delete its data and restart the server. The server has no command for it (see [Configuration](#configuration)).

**docker compose**

Run this in the folder that holds `docker-compose.yml`:

```sh
docker compose down -v && docker compose up -d
```

`-v` deletes the cache's volume and all the cached data in it. The new `up`
creates a fresh volume with the right owner.

**plain docker**

```sh
docker rm -f fscache
docker volume rm fscache-data
# then run the one command again (top of this page)
```

**Kubernetes**

Scale to zero, delete the PersistentVolumeClaim, create it again from the
manifest in [Kubernetes](kubernetes.md#persistentvolumeclaim), then scale back
up. A Deployment does not recreate a claim you deleted, so without the re-apply
the pod stays `Pending`. Save the PersistentVolumeClaim block as
`fscache-pvc.yaml` first, or apply the file you applied from
[Deploying on Kubernetes](kubernetes.md) again. Run these in the namespace you
deployed into: add `-n <namespace>` if it is not your current one.

```sh
kubectl scale deploy/fscache --replicas=0
kubectl delete pvc fscache-data
kubectl apply -f fscache-pvc.yaml   # the PersistentVolumeClaim block from kubernetes.md, saved as fscache-pvc.yaml
kubectl scale deploy/fscache --replicas=1
```

**bare binary**

Stop the server, delete its data directory, and start it again. The data directory is the one `FSCACHE_DATA_DIR` names: `/var/lib/fscache` with the systemd unit from [Install](install.md). Without the variable, it is `./data` in the folder you started the server from.

### Measuring with an empty cache

For a cold-cache measurement, clear both sides. Gradle's local build cache is on by default and serves hits from the client machine whatever you do to the server. Stop the Gradle daemon first, then delete the local cache:

```sh
./gradlew --stop                          # the daemon holding the client's cache
rm -rf ~/.gradle/caches/build-cache-1     # the client's cache
```

Without this, hits from the local cache make a cold build look faster than it is.

## Running on Kubernetes

The manifests are in [Deploying on Kubernetes](kubernetes.md). Run a single replica, as that page explains.

## Platforms and multi-arch images

Every image tag covers `linux/amd64` and `linux/arm64`, so `docker pull`, Kubernetes and podman pick the right one for the node, Apple Silicon and Graviton included. You can check:

```sh
docker manifest inspect ghcr.io/fosterstack/cache:latest \
  | jq -r '.manifests[] | select(.platform.os != "unknown") | "\(.platform.os)/\(.platform.architecture)"'
# linux/amd64
# linux/arm64
```

For each release's signatures, SBOMs and provenance, see [Verify a release](verify-release.md).

An exact tag never moves. A floating tag moves to newer releases.

| Tag | What it is |
|---|---|
| `vX.Y.Z` | The production image. Deploy this one. |
| `vX.Y.Z-fips` | The same source built with `GOFIPS140=v1.0.0`, <!-- pinned: upstream --> Go's FIPS 140-3 validated module. See [FIPS 140-3](fips.md). It has no floating tags: use its exact tag. |
| `vX.Y` | Floating: points to the newest `vX.Y.Z`. |
| `vX` and `latest` | Floating: they point to the newest release, and move only when a new release is higher than every earlier one. |

There are no macOS or Windows images or binaries. Docker on those systems runs a Linux VM and pulls `linux/*`.

## Troubleshooting without a shell in the image

The images have no shell, so `docker exec ... sh` fails. There is no debug image. Instead, run a separate container that shares the server's namespaces.

The commands below use the container name `fscache` and the volume name `fscache-data` of the one-command deploy. Under compose the names differ: find yours with `docker compose ps` and `docker volume ls`.

```sh
# a throwaway toolbox that sees the server's network and processes
docker run --rm -it --pid=container:fscache --network=container:fscache \
  busybox:1.37 sh

# the blob volume, read-only, to inspect what the server sees
docker run --rm -it -v fscache-data:/data:ro busybox:1.37 \
  sh -c 'du -sh /data; ls -la /data/data/blobs'
```

The path `/data/data/blobs` is for the one-command layout: the volume holds the server's home folder, and its data directory is `data` inside it. With the `/data` layout, use `/data/blobs`.

Inside the first one, the server is `localhost:8080`:

```sh
wget -qO- http://localhost:8080/healthz
```

The server runs as user 65532, and only that user can read its files. To read them from a toolbox, start the first toolbox command with `--cap-add SYS_PTRACE` added. Without it, `ls /proc/1/root` answers `Permission denied`. Adding `--user 65532` does not help: that is denied too.

```sh
docker run --rm -it --pid=container:fscache --network=container:fscache \
  --cap-add SYS_PTRACE busybox:1.37 sh
# inside it, /proc/1/root is the server's own view of its disk:
ls -la /proc/1/root/home/nonroot/data/blobs
```

That path is the data directory of the one-command layout. With the `/data` layout, use `/proc/1/root/data/blobs`.

On Kubernetes, attach a debug container to the running pod. Find the pod's name with `kubectl get pods -l app.kubernetes.io/name=fscache`. In our [Deployment](kubernetes.md) the container is named `fscache`:

```sh
kubectl debug -it <pod> --image=busybox:1.37 --target=fscache -- sh
```

The debug container shares the pod's network, and `--target` lets it see the server's processes, so `wget -qO- http://localhost:8080/healthz` works there. To read the server's files through `/proc/1/root/data`, the debug container must run as the server's user or have `SYS_PTRACE`. Our Deployment sets user 65532 for the whole pod, so the debug container runs as that user too. A namespace that enforces the `restricted` Pod Security profile refuses this debug container.

You choose and pin the toolbox image. It is not part of our release and our signatures do not cover it.

## Not a container shop? Bare binary + systemd

See [Install FosterStack Cache](install.md) for the download, verification and a systemd unit. For a network with no internet access, add [Installing on disconnected networks](offline-install.md).

## Verify what you're running

To check that an image is the one we signed, see [Verify a release](verify-release.md).
