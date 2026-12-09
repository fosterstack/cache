# Notes for the next release

This page lists the changes in the next release that you may notice or need to act on.

- The server is built with Go 1.27. Go 1.27 rejects a request that has more than 500 header lines with `431 Request
  Header Fields Too Large`, before it reaches the cache. Gradle and Maven build-cache clients send far fewer, so you
  need to do nothing.
- No macOS or Windows binaries are shipped; use the container image `ghcr.io/fosterstack/cache`
  ([how to run it](docker-deploy.md)). The release binaries are `fscache` and [`fscache-fips`](fips.md) for
  linux/amd64 and linux/arm64, on the [GitHub Releases page](https://github.com/fosterstack/cache/releases).
