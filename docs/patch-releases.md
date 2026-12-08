# Patch releases

A patch release fixes bugs and security flaws and adds no features. Apart from the fix itself, nothing behaves differently. It can carry dependency and image package updates, changes to our VEX statements (our signed notes on which known vulnerabilities do not affect our images), and bug fixes. It gets the next patch number and is signed with the same release key as every release.

Each fix ships as its own patch as soon as it is in our code, through the same build, test and signing steps as every release. It is published to GHCR and Docker Hub with identical digests, with release notes that list the fix.

`:vX.Y`, `:vX` and `:latest` are floating tags: they move to newer releases. `:vX.Y` moves to each new release of that line, such as each patch release. `:vX` and `:latest` move only when the new release is the highest version we have published. There are no floating `-fips` tags. To stay on exactly what you tested, pin `:vX.Y.Z` or a digest.
