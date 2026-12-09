# Upgrading and pinning a version

This page explains how images are tagged, how to pin a version, and how to move to another one.

## Which tag points at what

Images are published to `ghcr.io/fosterstack/cache` and mirrored, with the same digests, to `docker.io/fosterstack/cache`. A digest is the SHA-256 checksum that names one exact image. There are two image variants, production and [`-fips`](fips.md).

Versions have the form vX.Y.Z, where X is the major version, Y the minor and Z the patch number. A line is every release that shares the same X.Y. A floating tag moves to a newer release when one is published. We patch only the latest release, so a patch release is always the highest version, and it moves `:vX.Y`, `:vX` and `:latest`.

| Tag | What it is |
|---|---|
| `:vX.Y.Z` | The production image of exactly that release. |
| `:vX.Y.Z-fips` | The `-fips` image of exactly that release. The `-fips` image has this exact tag only; there are no floating tags for it. |
| `:vX.Y` | A floating tag for the X.Y line; it can move. Pin `:vX.Y.Z` or a digest. |
| `:vX` and `:latest` | Move only when the release is the highest released version. |

## Pin a version

`:latest`, `:vX.Y` and `:vX` move by design. For anything real, use an exact tag or a digest. The versions are on the [GitHub Releases page](https://github.com/fosterstack/cache/releases). Each release there has a `digests.json` file that gives its digests as `image-production` and `image-fips`, each starting with `sha256:`. Set `VERSION` to the version you want (the digest lines need `jq`):

```sh
VERSION=X.Y.Z
docker pull "ghcr.io/fosterstack/cache:v$VERSION"
# or, by digest, read from that release's digests.json
DIGEST=$(curl -fsSL "https://github.com/fosterstack/cache/releases/download/v$VERSION/digests.json" | jq -r '."image-production"')
docker pull "ghcr.io/fosterstack/cache@$DIGEST"
```

To see which version a running server is, read `version` in `/statusz` or in the [startup log line](logging.md#the-startup-line). On the default port, 8080 (when TLS is on, use `https://` and the server's address instead):

```sh
curl -s http://localhost:8080/statusz
# when authentication is on
curl -s -u 'USERNAME:PASSWORD' http://localhost:8080/statusz
```

With authentication on, use the username and password set in `FSCACHE_USERNAME` and `FSCACHE_PASSWORD`, or in `FSCACHE_RO_USERNAME` and `FSCACHE_RO_PASSWORD`.

## Move to another version

Only one server can use a data directory at a time. The running server holds an exclusive lock on the index in its data directory. So never run two servers on the same data directory, even briefly. The data directory is the folder that `FSCACHE_DATA_DIR` names. In the container image it is `/home/nonroot/data` by default. An upgrade replaces the old server and does not run beside it.

**Container**

1. Pull the new tag or digest.
2. Stop the old container with `docker stop -t 15 CONTAINER`, which sends `SIGTERM`. `docker ps` shows the container's name or ID. On `SIGTERM` or `SIGINT` the server tries to shut down cleanly, waiting up to 10 seconds for requests in flight. After 10 seconds it drops the requests still open and exits, and the next start repairs the index first (see below). The `-t 15` matters: by default Docker kills the container after 10 seconds, which can cut the shutdown short.
3. Start the new one with the same data volume and the same [`FSCACHE_` settings](../README.md#build-and-run-from-source), using the [`docker run` command](docker-deploy.md#the-one-command) you started the old one with and the tag or digest you pulled in step 1. If you gave the old container a name, remove it first with `docker rm CONTAINER`.

**Kubernetes**: use one replica and the `Recreate` strategy in the Deployment, as in the [Kubernetes page](kubernetes.md#deployment):

```yaml
spec:
  replicas: 1
  strategy:
    type: Recreate
```

To upgrade, keep the Deployment's `image` as the full reference to our image and change only its tag (`ghcr.io/fosterstack/cache:vX.Y.Z`) or digest (`ghcr.io/fosterstack/cache@sha256:...`) to the new one, then apply the Deployment.

The default rolling update starts the new pod before the old one stops. If the new pod starts while the old one still holds the lock, it exits after 5 seconds, and its log shows `fscache: fatal` with `open metadata store: metadata: open: timeout`.

**Binary**: download the new archive from the [GitHub Releases page](https://github.com/fosterstack/cache/releases), [verify it](install.md#verify-what-you-downloaded), replace the binary and restart the service.

If the old server did not exit cleanly, the new one logs `fscache: unclean shutdown detected`. It then repairs its index against the cache files on disk, and serves only when that is done. You don't need to act on that line: the repair runs by itself, and [logging](logging.md#other-lines) lists the lines it writes. On Kubernetes, give the server time for the repair with a startup probe, as [Startup and reconcile](kubernetes.md#startup-and-reconcile) shows.

## Go back

An earlier version can run on the data directory a later one wrote, but it may not find every entry. An entry is one stored result of a Gradle or Maven build step. Nothing is lost that a build can't make again. If you see errors after going back, [reset the cache](docker-deploy.md#resetting-the-cache). A reset deletes every entry, and your next builds store them again.
