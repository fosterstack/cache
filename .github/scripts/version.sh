#!/usr/bin/env bash
# Prints the version a build of this commit gets: x.y.z-g<hash> on develop, release/* and hotfix/* (x.y.z is the VERSION file),
# 0.0.0-g<hash> on every other branch. The g keeps a hash of digits only, or with a leading zero, a valid semver prerelease.
# main never builds.
set -euo pipefail
branch=${GITHUB_REF_NAME:-$(git branch --show-current)}
hash=$(git rev-parse --short=12 HEAD)
case "$branch" in
  '') echo "version.sh: no branch" >&2; exit 1 ;;
  main) echo "version.sh: main never builds" >&2; exit 1 ;;
  develop|release/*|hotfix/*)
    [ -f VERSION ] && version=$(cat VERSION) && [ "$(wc -l < VERSION)" = 1 ] && [[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
      { echo "version.sh: VERSION is not one line of x.y.z" >&2; exit 1; }
    echo "$version-g$hash" ;;
  *) echo "0.0.0-g$hash" ;;
esac
