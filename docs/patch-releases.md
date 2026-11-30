# Automatic patch releases

We ship fixes as patch releases that our build system cuts and signs with the one release signing key, so no person tags them. A patch carries only fixes: dependency and image package updates, VEX changes, and bug fixes that change no behavior. It gets the next patch number, so v0.3.0 is followed by v0.3.1.

A fix for a critical or high vulnerability is released as soon as it merges. Other fixes are batched, at most one patch a day. Every patch goes through the full release chain, is published to GHCR and Docker Hub with identical digests, and comes with generated release notes that list each fix.

`:X.Y`, `:X` and `:latest` are floating tags and can move. `:X` and `:latest` move only when the release is the highest version. To stay on exactly what you tested, pin `:X.Y.Z` or a digest.

We tag minor and major releases by hand.
