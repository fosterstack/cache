# FosterStack Cache v0.3 release notes (draft)

This release is built with **Go 1.27.4**<!-- pinned: upstream -->. It fixes **GO-2026-6809** (CVE-2026-111943) in Go's standard library: `Certificate.Verify` in crypto/x509 now returns an error for known intermediate certificates that are no longer trusted, which covers systems whose trust store has not been updated. The fix ships in this release, so there is no separate patch release for it.

v0.3 is free to use. We describe the paid tiers on our website but do not sell them yet.

Upgrade by pulling the new tag or `:latest`.

## What you get

- **Two images, both without a shell.** Each release publishes a production image and a `-fips` image for linux/amd64 and linux/arm64. Neither has a shell or a package manager, and there is no debug image.
- **Linux only.** The release archives are `fscache` and `fscache-fips` for linux/amd64 and linux/arm64. There are no macOS or Windows binaries; use the container image there.
- **Signatures you can check.** We sign every image and release file with one release key, and each signature is recorded in the public Rekor transparency log. The steps are in [Verify our images](verify-images.md) and [Verify a release](verify-release.md).

## What changes for Gradle and Maven users

- **Optional HTTPS.** Set `FSCACHE_TLS_CERT` and `FSCACHE_TLS_KEY` and the cache serves HTTPS, with TLS 1.2 as the minimum.
- **Clearer start-up.** The cache opens its listener first, warns about unknown `FSCACHE_` variables, and reports how many uploads it found.
- **Safer disk handling.** A failed recovery check, or an error while serving or shutting down, keeps the "unclean" marker so the next start checks again. Temporary files no longer share a name space with cache keys, and keys whose last part starts with `..` are stored in a fixed place.
- **Disk-trouble metrics.** `store_writable`, `store_free_bytes` and `put_errors_total{reason}` are new, and the store gauges are present from start-up.
- **No client addresses in failure logs.** A dropped client's address no longer appears in the cache's failure logs, including the lines Go's own server writes (for example a failed TLS handshake).
- **Credential check.** The configured credentials are compared as fixed-size digests, so the comparison no longer reveals how long a configured credential is.
- **Bounded metrics.** The HTTP method label on the request metrics takes only GET, HEAD, PUT and other, so a client sending unusual methods cannot create new metric series.
- **Store consistency.** Two uploads of the same key at once no longer leave the size record different from the stored bytes, and the size cap and eviction follow the stored bytes. A directory or other non-regular file at a key's path reads as not found, the store's scan follows no link, and a damaged record is reported as corrupt instead of stopping the cache.
- **One change you could notice.** Go 1.27<!-- pinned: upstream --> rejects a request with more than 500 header values with 431 Request Header Fields Too Large before it reaches the cache. Gradle and Maven build-cache clients send far fewer.

## How we build and sign

Every build runs as its own job on a fresh virtual machine that GitHub provides and then discards. A second, independent rebuild must produce the same result. Only the signing jobs can use the keys, and the jobs that build or test code hold none.

The release key lives in a cloud key service and never leaves it. It signs the images and the checksum list that covers every release archive. The archives are not signed one by one; the signed checksum list covers each of them.

We design this to meet the build-isolation asks of SLSA, NIST SP 800-53 Rev. 5 and Executive Order 14028 with its NIST guidance; we claim no certification. [Build and signing-key isolation](build-and-signing-isolation.md) names the controls and lists the known gaps.

Two limits: the jobs are separated at the level of a virtual machine, not on separate hardware, and we do not rotate the release key automatically.

## Dependency updates

- Go 1.27.4<!-- pinned: upstream -->.
- `github.com/prometheus/client_golang` 1.24.1 to 1.25.0, with its supporting libraries (`prometheus/common` 0.72.0, `prometheus/procfs` 0.22.0, `golang.org/x/sys` 0.48.0). <!-- pinned: upstream -->

The release page also carries `release-manifest.json`, which lists the commit, the images, archives and packages by digest, the module SBOMs, and the VEX files with their checksums.
