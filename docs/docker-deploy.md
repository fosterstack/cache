# One-command Docker deploy

## The one command

```sh
docker run -d --name fscache -p 127.0.0.1:8080:8080 -v fscache-data:/home/nonroot \
  -e FSCACHE_USERNAME=gradle -e FSCACHE_PASSWORD=change-me ghcr.io/fosterstack/cache:latest
```

Put a password of your own in place of `change-me`. The server does not start without a login.

The `127.0.0.1:` prefix keeps the port on this machine. A bare `-p 8080:8080` publishes to every interface, and over plain HTTP anyone on the network path can read the password. For a shared cache, use the compose example below, which also turns on TLS.

This gives you a working cache with a named volume that survives restarts. Point your build tool at it: [Gradle setup](gradle.md) or [Maven setup](maven.md).

Use `:latest` for a first look. For anything real, pin a version: see [upgrading and pinning](upgrading.md).

### Verify it is working

No Gradle project required. The cache protocol is a plain `GET`/`PUT` on the
request path, so `curl` exercises the whole round trip. It asks for your password:

```sh
curl -s localhost:8080/healthz                                   # -> ok
curl -s -w '%{http_code}\n' -u gradle -X PUT --data-binary 'hello' localhost:8080/testkey123   # -> 201
curl -s -u gradle localhost:8080/testkey123                      # -> hello
docker volume inspect fscache-data                               # where the data lives
```

Getting the same bytes back from the third command proves the entry was written and served.

A cache key is a path of segments made of `A-Za-z0-9._-`, with no `/cache/` prefix. A key with a space or `/../` gets `400`.

The image has no shell, so you cannot `docker exec` into it. To look inside, see [Troubleshooting](#troubleshooting-without-a-shell-in-the-image).

**Why the volume mounts at `/home/nonroot`.** The image sets no `FSCACHE_DATA_DIR`, so the server uses `./data` in its working directory `/home/nonroot`. Docker gives a fresh named volume the ownership of the directory it covers, and `/home/nonroot` belongs to uid `65532`, the user the server runs as. A fresh volume mounted anywhere else, `/data` included, is owned by root, and the server cannot write to it. To use `/data`, set `FSCACHE_DATA_DIR=/data` and change the owner first:

```sh
docker volume create fscache-data
docker run --rm -v fscache-data:/data busybox chown 65532:65532 /data
docker run -d --name fscache -p 127.0.0.1:8080:8080 -v fscache-data:/data \
  -e FSCACHE_DATA_DIR=/data -e FSCACHE_USERNAME=gradle -e FSCACHE_PASSWORD=change-me \
  ghcr.io/fosterstack/cache:latest
```

What the server writes to its log, including the startup line: [logging](logging.md).

## Sizing

The server is one static binary that idles in tens of megabytes, so you are sizing a disk, not a compute tier.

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

The server stores an entry and then evicts the least recently used, so the cache stays at or under the cap after each write. Uploads in flight sit outside the cap and outside `/statusz`: up to `FSCACHE_MAX_CONCURRENT_UPLOADS` of them (32 by default; `0` removes the limit), each at most the smaller of `FSCACHE_MAX_BODY_BYTES` (1 GiB by default) and the cap. On a small volume, lower those two settings so their product fits in your headroom.

At the larger end, the network matters more than the CPU. Put the server in the same region, ideally the same VPC, as the runners that use it.

**The server runs as uid 65532**, not root, and there is no shell to become root with. Whatever storage you attach must be writable by that uid: see the note above and [`securityContext`](kubernetes.md#securitycontext) on Kubernetes.

## A slightly more real deployment (docker-compose)

This is the shape for a shared cache. It listens on every interface so CI runners can reach it, so it needs a credential: a cache that anyone can write to can feed bytes into your builds. It also serves HTTPS, because over plain HTTP anyone on the network path can read the password and then write to your cache. Replace `vX.Y.Z` with the version you run.

```sh
sudo chown 65532:65532 /etc/fscache/tls/tls.crt /etc/fscache/tls/tls.key
```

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

**The compose file has no `HEALTHCHECK`, on purpose.** The image has no shell or `curl`, so a check inside the container would have nothing to run ([the images have no shell](#troubleshooting-without-a-shell-in-the-image)). Probe `/healthz` from outside instead, with your platform's HTTP health check or `curl -f https://HOST:8080/healthz` from a runner.

`/healthz` is liveness only and never reports disk trouble. To hear about a full or read-only data directory, alert on the `fscache_store_writable`, `fscache_store_free_bytes` and `fscache_put_errors_total` metrics (examples in [Kubernetes](kubernetes.md)).

## Configuration

You configure the server only with environment variables. The full table, with defaults, is in the [README](../README.md#build-and-run-from-source). In the image, `FSCACHE_DATA_DIR` defaults to `/home/nonroot/data`.

Four settings need more than a table row:

- **Read-only credentials** — `FSCACHE_RO_USERNAME` / `FSCACHE_RO_PASSWORD`, an
  optional second pair that can read cache entries but not write them. Give
  it to consumers that should only read; a write from it gets `403`.
- **Upload concurrency** — `FSCACHE_MAX_CONCURRENT_UPLOADS` bounds PUTs in
  flight (default `32`; `0` disables the bound). The request past the limit
  gets `429` with a `Retry-After` header and stores nothing. Build clients
  treat that as a cache miss, so the build still succeeds.
- **Oversized entries are refused, not evicted around** — an entry larger than
  the whole cache cap (`FSCACHE_MAX_BYTES`) gets `413` with
  `X-FSCache-Reject: entry-exceeds-cache-cap`, and nothing is evicted to make
  room. The build carries on; that output is just not cached.
- **HTTPS from the server itself** — `FSCACHE_TLS_CERT` / `FSCACHE_TLS_KEY`,
  a PEM certificate file (it may hold the chain) and its private key file,
  required together and unset by default. With both set, the server serves
  HTTPS only, on `FSCACHE_ADDR`, with TLS 1.2 as the minimum version, and
  HTTP/2 is not offered. A plain-HTTP request to that port gets `400`, and
  `/healthz` checks move to `https://`. Mount the files read-only, for example
  `-v /etc/fscache/tls:/etc/fscache/tls:ro` with
  `-e FSCACHE_TLS_CERT=/etc/fscache/tls/tls.crt -e FSCACHE_TLS_KEY=/etc/fscache/tls/tls.key`.
  Each file may be at most 1 MiB. The files are read only at startup, so
  after you replace them, restart the container. You can also end TLS in a
  reverse proxy in front of the server, which needs neither variable.
  The image has no CA certificate bundle, so the server cannot verify any
  outside certificate; it only presents the certificate and key you give it.
  If clients cannot connect over TLS, check from the client side:
  `openssl s_client -connect HOST:PORT -alpn http/1.1` (shows the certificate
  chain, the negotiated version and cipher, and the alert). The server does not
  log handshake failures at the default log level.

A bad numeric value stops the server at startup with a message that names the variable.

The server checks its settings before it touches the data directory. A bad or already-used `FSCACHE_ADDR` stops the start with a message naming the variable and the address, and leaves the data directory as it was.

After a crash, the server reconciles its stores before it serves. Connections that arrive meanwhile wait in the listen backlog, so a build client waits up to its read timeout and does not get connection-refused. Docker has no probe here, so nothing restarts the container during that window. On Kubernetes, the liveness probe can restart the pod; see [Kubernetes](kubernetes.md#startup-and-reconcile).

There is no settings page and no way to change configuration while the server runs, so the running server always matches the deployment file in your repository. There is also no admin interface for someone who finds the port to misuse.

Basic Auth is a client credential. It lives in every CI runner and every developer's `gradle.properties`, and it answers "may you read and write cache entries", not "may you reconfigure this server".

`/statusz` and the browser landing page sit behind the login unless
`FSCACHE_ANONYMOUS_LEVEL` is `readwrite`. `/healthz` and `/metrics` stay open, so liveness probes and Prometheus
scrapers need no credentials.

What the landing page and `/statusz` show: [status page](status-page.md).

## Resetting the cache

There is no purge endpoint and no admin interface, by design (see [Configuration](#configuration) and the [security policy](../SECURITY.md)). To reset the cache, remove the data and restart.

**docker compose**

```sh
docker compose down -v && docker compose up -d
```

`-v` removes the project-prefixed named volume; the fresh `up` re-seeds
ownership correctly.

**plain docker**

```sh
docker rm -f fscache
docker volume rm fscache-data
# then re-run the original docker run command
```

**Kubernetes**

Scale to zero, delete the PersistentVolumeClaim, create it again from the
manifest in [Kubernetes](kubernetes.md#persistentvolumeclaim), then scale back
up. A Deployment does not recreate a claim you deleted, so without the re-apply
the pod stays `Pending`. Save the PersistentVolumeClaim block as
`fscache-pvc.yaml` first, or apply the file that holds all four manifests.

```sh
kubectl scale deploy/fscache --replicas=0
kubectl delete pvc fscache-data
kubectl apply -f fscache-pvc.yaml   # the PersistentVolumeClaim block from kubernetes.md, saved as fscache-pvc.yaml
kubectl scale deploy/fscache --replicas=1
```

**bare binary**

Stop the process, `rm -rf` the data directory, start it again.

### Benchmarking honestly

For a cold-cache measurement, clear both sides. Gradle's local build cache is on by default and serves hits from the client machine whatever you do to the server:

```sh
rm -rf ~/.gradle/caches/build-cache-1     # the client's cache
./gradlew --stop                          # and the daemon holding it
```

Otherwise local hits flatter your "cold" number.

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

The list this command reads also holds one more entry per platform, our VEX attestation, which shows as `unknown/unknown`. The `jq` filter above leaves it out, and you need do nothing with it here. The image signature and release-manifest attestation are stored against each image digest. SBOMs and provenance are files on the GitHub release: see [Verify a release](verify-release.md).

| Tag | What it is |
|---|---|
| `vX.Y.Z` | The production image. Deploy this one. |
| `vX.Y.Z-fips` | The same source built with `GOFIPS140=v1.26.0` <!-- pinned: upstream -->, Go's FIPS 140-3 validated module. See [FIPS 140-3](fips.md). It has its exact tag only. |
| `vX.Y` | Floating: moves to each new release of that line. |
| `vX` and `latest` | Floating: move only when the release is the highest released version. |

There are no macOS or Windows images or binaries. Docker on those systems runs a Linux VM and pulls `linux/*`.

## Troubleshooting without a shell in the image

The images have no shell, so `docker exec ... sh` fails. There is no debug image. Instead, run a separate container that shares the server's namespaces.

```sh
# a throwaway toolbox that sees the server's network and processes
docker run --rm -it --pid=container:<name> --network=container:<name> \
  busybox:1.37 sh

# the blob volume, read-only, to inspect what the server sees
docker run --rm -it -v fscache-data:/data:ro busybox:1.37 \
  sh -c 'du -sh /data; ls -la /data/data/blobs'
```

Inside the first one, the server is `localhost:8080`:

```sh
wget -qO- http://localhost:8080/healthz
```

The server runs as user 65532, and its files are private to that user. To read them from inside the first toolbox, through the server's own view of the disk, start it with `--cap-add SYS_PTRACE` as well. Without it, `ls /proc/1/root` answers `Permission denied`. Do not add `--user 65532`: that is denied too.

```sh
docker run --rm -it --pid=container:<name> --network=container:<name> \
  --cap-add SYS_PTRACE busybox:1.37 sh
# inside it, with the volume mounted at /home/nonroot as in the command above:
ls -la /proc/1/root/home/nonroot/data/blobs
```

On Kubernetes, attach an ephemeral container to the running pod:

```sh
kubectl debug -it <pod> --image=busybox:1.37 --target=<container> -- sh
```

The debug container runs as the pod's user and `kubectl` gives it `SYS_PTRACE`, so `ls /proc/1/root/<data directory>` works there with no extra flag. In our [Deployment](kubernetes.md) the data directory is `/data`.

You choose and pin the toolbox image. It is not part of our release and our signatures do not cover it.

## Not a container shop? Bare binary + systemd

See [Install FosterStack Cache](install.md) for the download, verification and a systemd unit. For a network with no internet access, add [Installing on disconnected networks](offline-install.md).

## Verify what you're running

To check that an image is the one we signed, see [Verify a release](verify-release.md).
