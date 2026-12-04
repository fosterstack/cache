# Patch releases

A patch release carries only fixes: dependency and image package updates, VEX changes, and bug fixes that change no behavior. It gets the next patch number and is signed with the same release key as every release.

Each fix ships as its own patch as soon as it merges, through the full release chain. It is published to GHCR and Docker Hub with identical digests, with release notes that list the fix.

`:X.Y`, `:X` and `:latest` are floating tags and can move. `:X` and `:latest` move only when the release is the highest version. To stay on exactly what you tested, pin `:X.Y.Z` or a digest.
