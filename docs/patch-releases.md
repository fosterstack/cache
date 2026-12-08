# Patch releases

A patch release carries only fixes: dependency and image package updates, changes to our VEX statements (our signed notes on which known vulnerabilities do not affect our images), and bug fixes that change no behavior. It gets the next patch number and is signed with the same release key as every release.

Each fix ships as its own patch as soon as it merges, through the same build, test and signing steps as every release. It is published to GHCR and Docker Hub with identical digests, with release notes that list the fix.

`:vX.Y`, `:vX` and `:latest` are floating tags and can move. `:vX` and `:latest` move only when the release is the highest version. To stay on exactly what you tested, pin `:vX.Y.Z` or a digest.
