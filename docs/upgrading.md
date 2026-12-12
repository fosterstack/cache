# Upgrading and pinning a version

This page explains how images are tagged, how to pin a version, and how to move to another one.

## Which tag points at what

Images are published to `ghcr.io/fosterstack/cache` and mirrored, with the same digests, to `docker.io/fosterstack/cache`. There are two image variants, production and `-fips`.

| Tag | What it is |
|---|---|
| `:vX.Y.Z` | The production image of exactly that release. |
| `:vX.Y.Z-fips` | The `-fips` image of exactly that release. The `-fips` image has this exact tag only; there are no floating tags for it. |
| `:vX.Y` | A floating tag for the X.Y line; it can move. Pin `:vX.Y.Z` or a digest. |
| `:vX` and `:latest` | Move only when the release is the highest released version. |

## Pin a version

`:latest`, `:vX.Y` and `:vX` move by design. For anything real, use an exact tag or a digest.

```sh
docker pull ghcr.io/fosterstack/cache:vX.Y.Z
# or, by digest
docker pull ghcr.io/fosterstack/cache@DIGEST
```

Each release lists the digests in `digests.json` on its release page, as `image-production` and `image-fips`.

To see which version a running server is, read `version` in `GET /statusz` or in the startup log line. `/statusz` needs the login unless `FSCACHE_ANONYMOUS_LEVEL` is `readwrite`.

## Move to another version

One process holds the data directory's index under an exclusive lock, so never run two servers on the same data directory, even briefly. An upgrade replaces the old server and does not run beside it.

**Container**

1. Pull the new tag or digest.
2. Stop the old container. On `SIGTERM` or `SIGINT` the server tries to shut down cleanly, waiting up to 10 seconds for requests in flight.
3. Start the new one with the same data volume and the same `FSCACHE_` settings.

**Kubernetes**: use `replicas: 1` and `strategy.type: Recreate`, as in the [Kubernetes page](kubernetes.md). The default rolling update starts the new pod before the old one stops, and the two fight over the lock.

**Binary**: download the new archive, [verify it](install.md#verify-what-you-downloaded), replace the binary and restart the service.

If the old server did not exit cleanly, the new one reconciles the store before it serves. [Kubernetes](kubernetes.md#startup-and-reconcile) shows how to give it time. If the new server logs `fscache: unclean shutdown detected`, the old one did not stop cleanly; see [logging](logging.md).

## A server that has no login

Earlier versions ran with no login by default: anyone who could reach the port could read and write the cache. Now a server with no `FSCACHE_USERNAME` and `FSCACHE_PASSWORD` does not start. The container exits with code 1 and its log shows:

```text
{"level":"ERROR","msg":"fscache: fatal","error":"no login is set: set FSCACHE_USERNAME and FSCACHE_PASSWORD, or set FSCACHE_ANONYMOUS_LEVEL to read (downloads open) or readwrite (everything open)"}
```

Before you upgrade such a server, choose one:

- **Set a login** (what we recommend): set `FSCACHE_USERNAME` and `FSCACHE_PASSWORD`, and give the same login to your build tools ([Gradle](gradle.md), [Maven](maven.md)).
- **Keep downloads open**: set `FSCACHE_ANONYMOUS_LEVEL=read`. Uploads then need the login; with no login set, nobody can upload. Turn uploads off in every client that has no login (`isPush = false` in Gradle, `saveToRemote="false"` in Maven).
- **Keep everything open, as before**: set `FSCACHE_ANONYMOUS_LEVEL=readwrite`. The server logs a warning at every start.

A server that already sets a login needs no change.

## Go back

An earlier version can run on the data directory a later one wrote, but it may not find every entry. Nothing is lost that a build can't make again: if you see errors after going back, [reset the cache](docker-deploy.md#resetting-the-cache) and the next builds refill it.
