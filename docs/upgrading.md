# Upgrading and pinning a version

This page says how versions are named, how to pin one, and what to do when you move to another.

## Which tag points at what

Images are published to `ghcr.io/fosterstack/cache` and mirrored, with the same digests, to `docker.io/fosterstack/cache`. There are two image variants, production and `-fips`.

| Tag | What it is |
|---|---|
| `:X.Y.Z` | The production image of exactly that release. |
| `:X.Y.Z-fips` | The `-fips` image of exactly that release. The `-fips` image has this exact tag only; there are no floating tags for it. |
| `:X.Y` | A floating tag for the X.Y line; it can move. Pin `:X.Y.Z` or a digest. |
| `:X` and `:latest` | Move only when the release is the highest released version. |

A release is built and checked first on its `release/vX.Y` branch: that run pushes nothing, creates no release and moves no floating tag. Only the tag `vX.Y.Z` publishes, so a branch build never shows up as an image tag.

## Pin a version

A tag can move (`:latest`, `:X.Y` and `:X` do by design). For anything you run for real, use an exact tag, or the digest.

```sh
docker pull ghcr.io/fosterstack/cache:X.Y.Z
# or, by digest
docker pull ghcr.io/fosterstack/cache@sha256:<digest>
```

The digest of each image is listed in `digests.json` on the release page, under `image-production` and `image-fips`; pull by that digest.

To see which version a running server is, read the `version` field of `GET /statusz` (it also appears on the status page and in the startup log line). `/statusz` needs credentials when authentication is on.

## Move to another version

The cache keeps its entries in one data directory, and the metadata index in it is held under an exclusive lock by one process. Never run two servers on the same data directory, not even for a moment. So an upgrade replaces the old server; it does not run beside it.

**Container**

1. Pull the new tag or digest.
2. Stop the old container. On `SIGTERM` or `SIGINT` the server tries to shut down cleanly, waiting up to 10 seconds for requests in flight.
3. Start the new one with the same data volume and the same `FSCACHE_` settings.

**Kubernetes**: use `replicas: 1` and `strategy: Recreate`, as in the [Kubernetes page](kubernetes.md). The default rolling update starts the new pod before the old one stops, and the two contend for the lock.

**Binary**: download the new archive, [verify it](install.md#verify-what-you-downloaded), replace the binary and restart the service. The archive names are in [Install](install.md).

If the old server did not exit cleanly, the new one reconciles the store before it serves (see [Kubernetes](kubernetes.md) for how long that can take and how to give it room).

## Keep the old server's log lines

A pod that is replaced takes its log with it, and `kubectl logs deploy/fscache` shows only the current pod. The server writes only to standard output. If your cluster already ships container logs somewhere, the old pod's lines are there. If it does not, capture them yourself before each step: start a follow on the running pod, leave it running through the step, and save the new pod's log once it is up.

```sh
kubectl logs -f deploy/fscache > fscache-old-pod.log &
kubectl set image deploy/fscache fscache=ghcr.io/fosterstack/cache:X.Y.Z
kubectl rollout status deploy/fscache
kubectl logs deploy/fscache > fscache-new-pod.log
```

With `strategy: Recreate` the old pod is stopped first and the new pod starts after it, so the two logs never overlap. The container is named `fscache` in the [manifest](kubernetes.md#deployment); use your own name if you changed it.

What the lines tell you (the full list is in [logging](logging.md)):

- **Did the old server stop cleanly?** In `fscache-old-pod.log`, `fscache: shutting down` means it received `SIGTERM` and began to stop. Then look for the lines that say it did not finish cleanly: `fscache: store close failed; unclean marker kept` and `fscache: shutdown marker not cleared; next start will reconcile` (every version), and `fscache: unclean marker kept, next start reconciles` (v0.3 and later). The old log alone cannot show a clean stop: a pod killed after `terminationGracePeriodSeconds` can end at `shutting down` with none of these lines after it. The sure signal is in the new pod's log, in the next point.
- **Did the new server reconcile?** In `fscache-new-pod.log`, `fscache: unclean shutdown detected, reconciling stores before serving` followed by `fscache: reconciled` (with `adopted_blobs`, `dropped_records` and `removed_temp_files`) means the data directory was left unclean by the run before it. If the log reaches `fscache: starting` with neither line before it, the run before it had stopped cleanly. This holds the same way when the new server is the earlier version after a rollback.

## Go back

Roll back the Deployment to its previous revision, or name the earlier tag or digest, and keep the logs the same way:

```sh
kubectl logs -f deploy/fscache > fscache-new-pod.log &
kubectl rollout undo deploy/fscache
# or: kubectl set image deploy/fscache fscache=ghcr.io/fosterstack/cache:X.Y.Z
kubectl rollout status deploy/fscache
kubectl logs deploy/fscache > fscache-rolled-back-pod.log
```

With the container or the binary, run the earlier tag, digest or archive the same way you ran the new one.

### Can an earlier version read a data directory a later version wrote?

This is what the code of v0.2.2 and of v0.3 shows. Both keep the same three things in the data directory: the file `.unclean-shutdown`, the `blobs` directory and the index `meta.db`. Neither writes a version number into them, and neither refuses a directory because of which version wrote it. The index is a bbolt database with one bucket, `entries`, whose records are the same 16 bytes in both. Both versions use the same bbolt version. <!-- pinned: historical -->

The differences are small, and the first one matters:

- A key whose last path segment starts with two dots (`..`) is stored in a different folder by v0.3 than by v0.2.2. The earlier version looks for it in its own folder and does not find it, so on v0.2.2 a request for such a key can fail with a server error (500) instead of missing. Every other key is stored in the same place by both. <!-- pinned: historical -->
- v0.3 writes the files of uploads in progress to `blobs/+tmp`. If the stores were not closed cleanly, the earlier version removes the leftover files there on its next start. It leaves the empty `+tmp` directory in place.
- The earlier version does not remove the folders that eviction leaves empty. v0.3 does.

If you want a certain answer for your own data, copy the data volume first and start the earlier version on the copy, or start it on a fresh data directory ([resetting the cache](docker-deploy.md#resetting-the-cache)).
