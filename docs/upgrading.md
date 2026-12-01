# Upgrading and pinning a version

This page explains how images are tagged, how to pin a version, and how to move to another one.

## Which tag points at what

Images are published to `ghcr.io/fosterstack/cache` and mirrored, with the same digests, to `docker.io/fosterstack/cache`. There are two image variants, production and `-fips`.

| Tag | What it is |
|---|---|
| `:X.Y.Z` | The production image of exactly that release. |
| `:X.Y.Z-fips` | The `-fips` image of exactly that release. The `-fips` image has this exact tag only; there are no floating tags for it. |
| `:X.Y` | A floating tag for the X.Y line; it can move. Pin `:X.Y.Z` or a digest. |
| `:X` and `:latest` | Move only when the release is the highest released version. |

## Pin a version

`:latest`, `:X.Y` and `:X` move by design. For anything real, use an exact tag or a digest.

```sh
docker pull ghcr.io/fosterstack/cache:X.Y.Z
# or, by digest
docker pull ghcr.io/fosterstack/cache@sha256:<digest>
```

Each release lists the digests in `digests.json` on its release page, as `image-production` and `image-fips`.

To see which version a running server is, read `version` in `GET /statusz` or in the startup log line. `/statusz` needs credentials when authentication is on.

## Move to another version

One process holds the data directory's index under an exclusive lock, so never run two servers on the same data directory, even briefly. An upgrade replaces the old server and does not run beside it.

**Container**

1. Pull the new tag or digest.
2. Stop the old container. On `SIGTERM` or `SIGINT` the server tries to shut down cleanly, waiting up to 10 seconds for requests in flight.
3. Start the new one with the same data volume and the same `FSCACHE_` settings.

**Kubernetes**: use `replicas: 1` and `strategy: Recreate`, as in the [Kubernetes page](kubernetes.md). The default rolling update starts the new pod before the old one stops, and the two fight over the lock.

**Binary**: download the new archive, [verify it](install.md#verify-what-you-downloaded), replace the binary and restart the service.

If the old server did not exit cleanly, the new one reconciles the store before it serves. [Kubernetes](kubernetes.md#startup-and-reconcile) shows how to give it time.

## Keep the old server's log lines

A replaced pod takes its log with it, and `kubectl logs deploy/fscache` shows only the current pod. Read the new pod's log right after the change and keep it:

```sh
kubectl set image deploy/fscache fscache=ghcr.io/fosterstack/cache:X.Y.Z
kubectl rollout status deploy/fscache
kubectl logs deploy/fscache > fscache-new-pod.log
```

With `strategy: Recreate` the old pod stops before the new one starts, so the two logs do not overlap. The container is named `fscache` in the [manifest](kubernetes.md#deployment). To keep the old pod's own lines too, and if your cluster does not already ship container logs somewhere, run `kubectl logs -f deploy/fscache > fscache-old-pod.log` in a second terminal before the `set image` command.

What the lines tell you (the full list is in [logging](logging.md)):

- **Did the old server stop cleanly?** In `fscache-new-pod.log`, a log that reaches `fscache: starting` with no `fscache: unclean shutdown detected` line means it did. In `fscache-old-pod.log`, `fscache: shutting down` means it received `SIGTERM` and began to stop. These lines mean it did not finish cleanly: `fscache: store close failed; unclean marker kept`, `fscache: shutdown marker not cleared; next start will reconcile` and `fscache: unclean marker kept, next start reconciles`. The old log alone cannot prove a clean stop, because a pod killed after `terminationGracePeriodSeconds` can end at `shutting down`; the new pod's log settles it.
- **Did the new server reconcile?** In `fscache-new-pod.log`, `fscache: unclean shutdown detected, reconciling stores before serving` followed by `fscache: reconciled` (with `adopted_blobs`, `dropped_records` and `removed_temp_files`) means the run before it left the data directory unclean. If the log reaches `fscache: starting` without either line, the run before it stopped cleanly.

## Go back

Roll the Deployment back to its previous revision, or name the earlier tag or digest, and read the logs the same way (to keep the lines of the pod you are leaving, run `kubectl logs -f deploy/fscache > fscache-new-pod.log` in a second terminal first):

```sh
kubectl rollout undo deploy/fscache
# or: kubectl set image deploy/fscache fscache=ghcr.io/fosterstack/cache:X.Y.Z
kubectl rollout status deploy/fscache
kubectl logs deploy/fscache > fscache-rolled-back-pod.log
```

With a container or binary, run the earlier tag, digest or archive the way you ran the new one.

### Can an earlier version read a data directory a later version wrote?

Going from v0.3 back to v0.2.2 works with the same data directory. Both and v0.3 keep the same three things there: the file `.unclean-shutdown`, the `blobs` directory and the index `meta.db`. Neither writes a version number into them or refuses a directory because of which version wrote it, and the index records are the same size in both.

The differences are small, and the first one matters:

- A key whose last path segment starts with two dots (`..`) is stored in a different folder by v0.3 than by v0.2.2. v0.2.2 looks for it in its own folder and does not find it, so a request for such a key can fail with a server error (500) instead of missing. Every other key is stored in the same place by both. <!-- pinned: historical -->
- v0.3 writes the files of uploads in progress to `blobs/+tmp`. If the stores were not closed cleanly, the earlier version removes the leftover files there on its next start. It leaves the empty `+tmp` directory in place.
- The earlier version does not remove the folders that eviction leaves empty. v0.3 does.

To be sure for your own data, copy the data volume first and start the earlier version on the copy, or start it on a fresh data directory ([resetting the cache](docker-deploy.md#resetting-the-cache)).
