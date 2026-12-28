# Notes for the next release

Changes you could notice since the last release.

- The server needs a login by default. A server with no `FSCACHE_USERNAME` and `FSCACHE_PASSWORD` does not start
  unless `FSCACHE_ANONYMOUS_LEVEL` is `read` or `readwrite`. Before you upgrade such a server, see
  [Upgrading](upgrading.md#a-server-that-has-no-login).
- The server does not start when its data directory is on a filesystem that treats upper and lower case as the same, such
  as a typical macOS folder mounted into Docker, because two different cache entries could overwrite each other there.
  The log shows `open blob store: blobstore: the data directory's filesystem does not distinguish upper and lower case;
  use one that does`. Put the data directory on a case-sensitive filesystem, such as a
  [Docker named volume](docker-deploy.md).

- Go 1.27: a request with more than 500 header values is rejected with 431 Request Header Fields Too Large before it
  reaches the cache. Gradle and Maven build-cache clients send far fewer.
- [Android builds](android.md): how an Android project uses the cache. Our release tests include a small Android
  project built against the cache.
- No macOS or Windows binaries are shipped; use the container image. The release binaries are fscache and
  fscache-fips for linux/amd64 and linux/arm64.
