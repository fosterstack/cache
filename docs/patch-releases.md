# Patch releases

A patch release fixes bugs and security flaws and adds no features. Apart from the fix itself, nothing behaves differently. It can carry dependency and image package updates, VEX changes and bug fixes. It gets the next patch number and is signed with the same release key as every release.

Each fix ships as its own patch once it merges, tested and signed like every release. It is published to GHCR and Docker Hub with identical digests, with release notes that list the fix.

`:vX.Y`, `:vX` and `:latest` are floating tags and can move. `:vX` and `:latest` move only when the release is the highest version. To stay on exactly what you tested, pin `:vX.Y.Z` or a digest.
