# Patch releases

A patch release fixes bugs and security flaws and adds no features. Apart from the fix itself, nothing behaves differently. It can carry dependency and image package updates, changes to our [VEX statements](using-our-vex.md), and bug fixes. It gets the next patch number and is signed with the same release key as every release.

Each fix ships as its own patch release as soon as the fix is ready. A patch is built and signed by the same steps as every release, but it gets fewer tests before it ships. Here is what it goes through:

- We run the tests we run on every change, on both chips we support, amd64 and arm64. The images built from the fix are scanned for known vulnerabilities.
- Before the release starts, we run the images built from the fix and check that the bug is gone.
- The release checks that those tests and scans passed. It builds the images again and stops unless they match the tested images bit for bit. It scans them again with Amazon Inspector, Docker Scout and Google Artifact Analysis, then signs them.

A patch does not get the extra tests a minor or major release gets, including tests that run the images with Gradle, Maven and Kubernetes and a test that the server makes no outbound connection. [How a release is built](controls.md#how-a-release-is-built) lists every step.

A patch is published to GitHub Container Registry (ghcr.io) and Docker Hub with identical digests. Its release notes, on this repository's GitHub Releases page, list the fix.

`:vX.Y`, `:vX` and `:latest` are floating tags: they move to newer releases. `:vX.Y` moves to each new release of that line, such as each patch release. `:vX` and `:latest` move only when the new release is the highest version we have published. The `-fips` images, built with a FIPS 140-3 validated cryptographic module ([details](fips.md)), have no floating tags. To stay on exactly what you tested, pin `:vX.Y.Z` (or `:vX.Y.Z-fips`) or a digest.
