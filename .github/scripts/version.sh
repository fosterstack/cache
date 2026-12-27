#!/usr/bin/env bash
# Prints the version a build of this commit gets, or for next-patch the next patch release. x.y.z is the VERSION file.
#   Release's start (a pushed tag, a maintainer's signed tag or an automated patch tag): x.y.z of the commit being built,
#     never read from the tag's name.
#   a push to develop, release/* or hotfix/*: x.y.z-g<hash>, the candidate's name.
#   a push to any other branch: 0.0.0-g<hash>.
# The g keeps a hash of digits only, or with a leading zero, a valid semver prerelease. A push to main never builds.
set -euo pipefail
# accepts: 0.4.1, 12.0.30; refuses: 0.4, 01.2.3, 0.4.1-rc1, v0.4.1
rx='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
version_file() {
  local version
  [ -f VERSION ] && [ "$(wc -l < VERSION)" = 1 ] && version=$(cat VERSION) && [[ "$version" =~ $rx ]] ||
    { echo "version.sh: VERSION is not one line of x.y.z" >&2; exit 1; }
  echo "$version"
}
if [ "${1:-}" = next-patch ]; then
  version=$(version_file)
  IFS=. read -r major minor patch <<< "$version"
  tags=$(git ls-remote --tags --refs origin "v$major.$minor.*")
  while read -r _ ref; do
    tagged=${ref#"refs/tags/v$major.$minor."}
    case $tagged in ''|*[!0-9]*) continue ;; esac
    [ "$tagged" -le "$patch" ] || patch=$tagged
  done <<< "$tags"
  echo "$major.$minor.$((patch + 1))"
  exit
fi
if [ "${GITHUB_REF_TYPE:-}" = tag ]; then
  version=$(version_file)
  echo "$version"
  exit
fi
branch=${GITHUB_REF_NAME:-$(git branch --show-current)}
hash=$(git rev-parse --short=12 HEAD)
case "$branch" in
  '') echo "version.sh: no branch" >&2; exit 1 ;;
  main) echo "version.sh: main never builds" >&2; exit 1 ;;
  develop|release/*|hotfix/*) version=$(version_file); echo "$version-g$hash" ;;
  *) echo "0.0.0-g$hash" ;;
esac
