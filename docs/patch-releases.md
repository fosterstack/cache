# Patch releases

A patch release fixes bugs and security flaws and adds no features. Apart from the fix itself, nothing behaves differently. It can also carry dependency and image package updates, and changes to our [VEX statements](using-our-vex.md). A VEX statement tells your scanner which known vulnerabilities do not affect our images, so it stops reporting them. A patch release gets the next patch number and is signed with the same [release key](verify-key.md) as every release.

Each fix ships as its own patch release as soon as the fix is ready. A patch is built and signed by the same steps as every release, but it gets fewer tests before it ships. Here is what it goes through:

- We run the same tests we run on every change. They run on both chips we support, amd64 and arm64. We scan the images built from the fix for known vulnerabilities.
- We run the images built from the fix and check that the bug is gone.
- Before we publish, we check that the tests and scans above passed. We build the images again and compare them bit for bit with the tested images. If they differ, the patch is not published. We scan the new images again for known vulnerabilities, then sign them.

A patch does not get the extra tests a minor or major release gets. Those include tests that run the images with Gradle, Maven and Kubernetes, and a test that the server makes no outbound connection. [How a release is built](controls.md#how-a-release-is-built) lists every step.

A patch is published to GitHub Container Registry (ghcr.io) and Docker Hub with identical digests. A digest is the SHA-256 checksum that names one exact image. The patch's release notes list the fix, on our [GitHub Releases page](https://github.com/fosterstack/cache/releases). Every patch appears there, and GitHub can notify you of new releases if you watch the repository for releases.

Versions have the form vX.Y.Z, where X is the major version, Y the minor and Z the patch number. A line is every release that shares the same X.Y. `:vX.Y`, `:vX` and `:latest` are floating tags: they move to newer releases. `:vX.Y` moves to each new release of that line, such as each patch release. `:vX` and `:latest` move only when the new release is the highest version we have published. We patch only the latest release, so a patch release is always the highest version, and it moves `:vX.Y`, `:vX` and `:latest`. The `-fips` images, built with a FIPS 140-3 validated cryptographic module ([details](fips.md)), have no floating tags. To stay on exactly what you tested, [pin](upgrading.md#pin-a-version) `:vX.Y.Z` (or `:vX.Y.Z-fips`) or a digest.
