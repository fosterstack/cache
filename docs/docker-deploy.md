# One-command Docker deploy

## The one command

```sh
docker run -d -p 127.0.0.1:8080:8080 -v fscache-data:/home/nonroot ghcr.io/fosterstack/cache:latest
```

The `127.0.0.1:` prefix binds the port to loopback: the cache is reachable
from this machine only, which is the right shape for a trial — a bare
`-p 8080:8080` publishes to every interface, and on a cloud host that is a
world-writable, unauthenticated cache the moment the command returns. The
production shape (all interfaces, Basic Auth on) is the compose example
below.

That's a working, persistent (named volume) deployment. Point your build
tool at it — [Gradle setup](gradle.md) / [Maven setup](maven.md) — and
you're done.

Pin a version tag for anything real; `:latest` is for a first look.
How tags move, and how to upgrade, is on [upgrading and pinning](upgrading.md).

### Verify it is working

No Gradle project required. The cache protocol is a plain `GET`/`PUT` on the
request path, so `curl` exercises the whole round trip:

```sh
curl -s localhost:8080/healthz                                   # -> ok
curl -s -w '%{http_code}\n' -X PUT --data-binary 'hello' localhost:8080/testkey123   # -> 201
curl -s localhost:8080/testkey123                                # -> hello
docker volume inspect fscache-data                               # where the data lives
```

The same bytes coming back from the third command is the whole proof: the blob
was written, indexed, and served.

Cache keys are path segments of `[A-Za-z0-9._-]`, so `testkey123` is valid and
a key with a space or a `/../` is rejected with `400`. There is no `/cache/`
prefix — the entire request path is the key.

Host-side inspection is the only way to look inside: the production image has no
shell by design, so `docker exec` is deliberately foreclosed. The data sits at
the nonroot user's home inside the container and in the named volume on the
host.

**Why the volume mounts at `/home/nonroot` and not `/data`:** the image
sets no `FSCACHE_DATA_DIR`, so the server uses its default of `./data`,
resolved against the image's working directory `/home/nonroot` — i.e.
`/home/nonroot/data`. Mounting there is also what gets you a writable
volume for free: Docker seeds a *fresh* named volume with the ownership of
the image directory it covers, and `/home/nonroot` is owned by `65532`.
Mount a fresh named volume anywhere else — `/data` included — and Docker
creates it `root:root`, which the nonroot server cannot write to. If you
prefer an explicit `/data`, you must set `FSCACHE_DATA_DIR=/data` **and**
chown the volume first:

```sh
docker volume create fscache-data
docker run --rm -v fscache-data:/data busybox chown 65532:65532 /data
docker run -d -p 127.0.0.1:8080:8080 -v fscache-data:/data \
  -e FSCACHE_DATA_DIR=/data ghcr.io/fosterstack/cache:latest
```

What the server writes to its log, including the startup line: [logging](logging.md).

## Sizing

The server is a single static Go binary that idles in tens of megabytes.
On any of these, the operating system is most of the footprint — you are
sizing a disk, not a compute tier.

| | vCPU | RAM | Disk |
|---|---|---|---|
| **Absolute minimum** | 1 | 1 GB | cache cap + ~5 GB for OS/overhead |
| **Recommended start** (~5–20 devs + CI) | 1–2 | 2 GB | 25–50 GB SSD |
| **Larger CI farms** | 2–4 | 4–8 GB | cap + ~20% headroom |

It depends on your build graph. If you are choosing a droplet size, take
the recommended row. It is hard to be CPU-bound here: the hot path is a
content-addressed blob read or write, not computation.

**Disk is the real variable.** Size it from your eviction cap plus ~20%
headroom, not the other way round: set `FSCACHE_MAX_BYTES` (see
[Configuration](#configuration)) to the cap you want and provision the
volume above it.

`FSCACHE_MAX_BYTES` is in **bytes**, so the value is easy to get wrong by a
factor of 1024. Copy one of these rather than doing the arithmetic:

| Cap | `FSCACHE_MAX_BYTES` |
|---|---|
| 10 GiB | `10737418240` |
| 20 GiB | `21474836480` |
| 50 GiB | `53687091200` |
| 100 GiB | `107374182400` |

It must be smaller than the volume. A value that looks like 20 GiB but is
actually 20 MiB (`20971520`) produces constant eviction and a hit rate that
never climbs — which reads like "the cache isn't helping" rather than a typo.
`/statusz` shows the parsed cap next to current usage, which is the fastest way
to catch it. The server stores an entry first and then evicts
least-recently-used entries, so the cache is normally kept at or under the cap
after each write, and the disk can briefly hold more while uploads are in
flight. Those in-flight bytes sit outside the cap and outside `/statusz`: up to
`FSCACHE_MAX_CONCURRENT_UPLOADS` uploads (32 by default; `0` removes the bound)
at once, each at most the smaller of `FSCACHE_MAX_BODY_BYTES` (1 GiB by
default) and the cap. The ~20% headroom above assumes typical entries of tens
of megabytes; on a small volume, lower `FSCACHE_MAX_CONCURRENT_UPLOADS` or
`FSCACHE_MAX_BODY_BYTES` so that product fits in the headroom. Leaving
`FSCACHE_MAX_BYTES` at its `0` (unbounded) default on a small volume is the
most common way to fill your disk.

**At the larger end, the network matters more than the CPU.** Throughput
and round-trip latency between the cache and your CI runners set your hit
latency; a colocated 1 vCPU box beats a cross-region 8 vCPU one. Put the
server in the same region — ideally the same VPC — as the runners that
hammer it.

**It runs as nonroot (uid 65532) by default**, set in the
image — there is no root process in the container and no shell to become one
with. Whatever storage you attach has
to be writable by uid 65532; see the mount note above, and
[`securityContext`](kubernetes.md#securitycontext) on Kubernetes.

## A slightly more real deployment (docker-compose)

This is the production shape, and it is authenticated on purpose: it
publishes on every interface so CI runners can reach it, and a cache that
untrusted parties can write to can feed bytes into your builds — so the
port never opens beyond loopback without the credential. It also serves
HTTPS, because over plain HTTP anyone on the network path reads the password
from every request and can then write to your cache.

```yaml
services:
  fscache:
    image: ghcr.io/fosterstack/cache:latest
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

**No Docker-native `HEALTHCHECK` in the compose file above, on purpose:**
the image has no shell, no `curl`/`wget`,
no second binary inside the container to run a healthcheck command with.
A container-internal `HEALTHCHECK: [...]` directive would have nothing
valid to execute. Probe `/healthz` from *outside* the container instead —
your container platform's own HTTP healthcheck (Kubernetes `livenessProbe` with
`httpGet`, an external monitoring check, or `curl -f
https://HOST:8080/healthz` from the host/CI runner). This is a direct
consequence of the minimal-image design; see
[the images have no shell](verify-images.md#the-images-have-no-shell).

`/healthz` is liveness only and never reports disk trouble. To be told about a
full or read-only data directory, alert on the `fscache_store_writable`,
`fscache_store_free_bytes` and `fscache_put_errors_total` metrics (see the
alerting examples in [Kubernetes](kubernetes.md)).

## Configuration

All configuration is environment variables. The full table, with defaults, is in the main
[README](../README.md#build-and-run-from-source). In the image `FSCACHE_DATA_DIR` defaults to
`./data`, which resolves to `/home/nonroot/data`.

Four settings that need more than a table row:

- **Read-only credentials** — `FSCACHE_RO_USERNAME` / `FSCACHE_RO_PASSWORD`, an
  optional second username/password pair that can read cache entries but not
  write them. Point untrusted or CI-only consumers at the read-only pair; a
  write from it gets `403`.
- **Upload concurrency** — `FSCACHE_MAX_CONCURRENT_UPLOADS` bounds PUTs in
  flight (default `32`; `0` disables the bound). The request past the limit
  gets `429` with a `Retry-After` header and stores nothing. Build clients
  treat any error as a cache miss, so a refused upload degrades caching, never
  the build.
- **Oversized entries are refused, not evicted around** — an entry larger than
  the whole cache cap (`FSCACHE_MAX_BYTES`) gets `413` with
  `X-FSCache-Reject: entry-exceeds-cache-cap`, and nothing is evicted to make
  room. Gradle and Maven builds carry on; the oversized output simply isn't
  cached.
- **HTTPS from the server itself** — `FSCACHE_TLS_CERT` / `FSCACHE_TLS_KEY`,
  a PEM certificate file (it may hold the chain) and its private key file,
  required together and unset by default. With both set, the server serves
  HTTPS only, on `FSCACHE_ADDR`, with TLS 1.2 as the minimum version, and
  HTTP/2 is not offered. A plain-HTTP request to that port gets `400`, and
  `/healthz` checks move to `https://`. Mount the files read-only, for example
  `-v /etc/fscache/tls:/etc/fscache/tls:ro` with
  `-e FSCACHE_TLS_CERT=/etc/fscache/tls/tls.crt -e FSCACHE_TLS_KEY=/etc/fscache/tls/tls.key`.
  Each file may be at most 1 MiB. The files are read only at startup: replace
  them, then restart the container. Terminating TLS in a reverse proxy in front
  of the server remains the other option, and needs neither variable.
  The image has no CA certificate bundle, so the server cannot verify any
  outside certificate; it only presents the certificate and key you give it.
  If clients cannot connect over TLS, check from the client side:
  `openssl s_client -connect HOST:PORT -alpn http/1.1` (shows the certificate
  chain, the negotiated version and cipher, and the alert). The server does not
  log handshake failures at the default log level.

A bad numeric value in any of these stops the server at startup with a message
naming the variable, rather than silently falling back to a default.

The server checks everything before it touches the data directory. A bad or
already-taken `FSCACHE_ADDR` stops the start with a message naming
`FSCACHE_ADDR` and the address, and leaves `FSCACHE_DATA_DIR` exactly as it
was (nothing created, no marker written). The listen socket is opened first
and answers only once the stores are ready, so after a crash, when the server
reconciles the stores before serving, connections that arrive meanwhile are
accepted by the kernel and wait in the listen backlog until it finishes. A
build client waits up to its read timeout instead of getting
connection-refused. Docker has no probe of its own here (the image ships no
`HEALTHCHECK`), so nothing restarts the container during that window. On
Kubernetes it is the liveness probe that can restart the pod; see
[Kubernetes](kubernetes.md#startup-and-reconcile).

Configuration is environment variables only, on purpose. There is no settings
page and no runtime reconfiguration, which means the running server always
matches the deployment manifest in your git repository — diffable, reviewable,
and with no drift to reconcile. It also means there is no mutable admin surface
for whoever finds the port.

Basic Auth is the **client** credential: it lives in every CI runner and every
developer's `gradle.properties`, and it answers "may you read and write cache
entries", never "may you reconfigure this server". Read-only status is a fine
thing to gate behind it; administration is not, and doing that properly would
mean a second credential system, roles, and an audit log — the appliance path
this project deliberately avoids.

`/statusz` and the browser landing page sit behind Basic Auth when it is
enabled. `/healthz` and `/metrics` stay open, so liveness probes and Prometheus
scrapers need no credentials.

What the landing page and `/statusz` show: [status page](status-page.md).

After a crash or a forced stop the server reconciles its stores before it serves: [crash recovery](crash-recovery.md).

## Resetting the cache

There is no purge endpoint and no admin UI, by design — see
[Configuration](#configuration) and the
[security policy](../SECURITY.md). The server cannot be reconfigured or emptied
at runtime by anyone, including us. Resetting means removing the data and
restarting, which is declarative and leaves an audit trail in whatever manages
your deployment.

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
PersistentVolumeClaim manifest in [Kubernetes](kubernetes.md#persistentvolumeclaim),
then scale back up. A Deployment does not recreate a claim you deleted, so
without the re-apply the pod stays `Pending` with "persistentvolumeclaim
fscache-data not found". After the re-apply the pod comes back with a fresh,
empty volume. Save the PersistentVolumeClaim block from the Kubernetes page as
`fscache-pvc.yaml` first; if you kept all four manifests in one file as that page
suggests, apply that file instead (re-applying the unchanged Secret, Deployment
and Service is harmless).

```sh
kubectl scale deploy/fscache --replicas=0
kubectl delete pvc fscache-data
kubectl apply -f fscache-pvc.yaml   # the PersistentVolumeClaim block from kubernetes.md, saved as fscache-pvc.yaml
kubectl scale deploy/fscache --replicas=1
```

**bare binary**

Stop the process, `rm -rf` the data directory, start it again.

### Benchmarking honestly

A cold-cache measurement has to purge **both** sides. Gradle's local build cache
is on by default and will serve hits from the client machine no matter what you
do to the server:

```sh
rm -rf ~/.gradle/caches/build-cache-1     # the client's cache
./gradlew --stop                          # and the daemon holding it
```

Skip that and your "cold" number is flattered by local hits, which is how a
remote cache gets credit for work it never did.

## Running on Kubernetes

Plain manifests — Deployment, PVC, Service, `securityContext` — are in
[Deploying on Kubernetes](kubernetes.md). Note the single-replica
constraint documented there before you scale anything.

## Platforms and multi-arch images

Every image tag is a **multi-arch manifest** covering `linux/amd64` and
`linux/arm64`, so `docker pull` (or Kubernetes, or podman) selects the right
image for the node automatically — Apple Silicon and Graviton included. You
never pick an architecture-specific tag.

You can confirm that rather than take our word for it:

```sh
docker manifest inspect ghcr.io/fosterstack/cache:latest \
  | jq -r '.manifests[] | select(.platform.os != "unknown") | "\(.platform.os)/\(.platform.architecture)"'
# linux/amd64
# linux/arm64
```

Exactly two runnable platforms. The index also holds one VEX attestation child
per platform; it lists as `unknown/unknown`, which the filter above leaves out.
The image signature and the release-manifest attestation are stored against
each digest rather than as entries in this index. The SBOMs and provenance are
files on the GitHub release — see [Verify our images](verify-images.md).

There are no darwin or windows images: containers on those platforms run a
Linux VM, and it pulls `linux/*` like any other Linux host. There is no native
macOS binary from v0.3.0 either; on a Mac, run the image. <!-- pinned: historical -->

## Troubleshooting without a shell in the image

The production image has no shell, so `docker exec ... sh` into it fails.
That is deliberate — see [Platforms and multi-arch images](#platforms-and-multi-arch-images)
above and the [variant docs](verify-images.md#the-images-have-no-shell).
From v0.3.0 there is no `:debug` image (it is only on earlier releases, see <!-- pinned: historical -->
[verify-images.md](verify-images.md#releases-before-v030)): you bring the
tools in a separate container that shares the server's namespaces.

```sh
# a throwaway toolbox that sees the server's network and processes
docker run --rm -it --pid=container:<name> --network=container:<name> \
  busybox:stable sh

# the blob volume, read-only, to inspect what the server sees
docker run --rm -it -v fscache-data:/data:ro busybox:stable \
  sh -c 'du -sh /data; ls -la /data/data/blobs'
```

Inside the first one, the server is `localhost:8080`:

```sh
wget -qO- http://localhost:8080/healthz
```

On Kubernetes, attach an ephemeral container to the running pod:

```sh
kubectl debug -it <pod> --image=busybox:stable --target=<container>
```

The toolbox image is yours to choose and pin; it is not part of the release
and is not covered by its signatures.

## Not a container shop? Bare binary + systemd

See [Install FosterStack Cache](install.md) — download, verify, and a
systemd unit. That page is the base install for every non-container
deployment; ["Installing on disconnected networks"](offline-install.md)
covers only the air-gap deltas on top of it.

## Verify what you're running

Before or after deploying, confirm the image is the real, signed,
attested thing — see [Verify our images](verify-images.md).
