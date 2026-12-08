#!/usr/bin/env bash
# bin/promote-plan.sh: names the candidate CI built for the commit Promote runs on, and writes it to $GITHUB_OUTPUT.
# Env: START (minor | major | personas | main), REF (the ref Promote was started on), COMMIT, GITHUB_ACTOR, GH_TOKEN;
# run in a checkout of COMMIT with its tags. Output: version, release_branch, candidate, digest, candidate_fips, digest_fips.
# A develop-to-release start (minor, major) runs on develop; a personas or main start runs on a release branch.
set -euo pipefail
case "$START" in
  minor|major) [ "$REF" = refs/heads/develop ] || { echo "::error::a promotion starts from develop, not from ${REF}"; exit 1; } ;;
  personas|main) [[ "$REF" == refs/heads/release/* ]] || { echo "::error::the ${START} start runs on a release branch, not on ${REF}"; exit 1; } ;;
  *) echo "::error::the start is minor, major, personas or main, not ${START}"; exit 1 ;;
esac
version=$(cat VERSION)
tags=$(git tag --points-at "$COMMIT" --list "${version}-g*")
if [ "$(grep -c . <<<"$tags")" != 1 ]; then
  echo "::error::CI has not put exactly one candidate tag ${version}-g<hash> on ${COMMIT}: [${tags}]"
  exit 1
fi
candidate="ghcr.io/fosterstack/cache-candidates:${tags}"
candidate_fips="${candidate}-fips"
creds="${GITHUB_ACTOR}:${GH_TOKEN}"
# the digest is the sha256 of the manifest's bytes as the registry returns them:
# hashed from the file, never through a variable or a here-string
skopeo inspect --raw --creds "$creds" "docker://${candidate}" > manifest.json || {
  echo "::error::the candidate ${candidate} is not in the registry (is CI finished?)"
  exit 1
}
skopeo inspect --raw --creds "$creds" "docker://${candidate_fips}" > manifest_fips.json || {
  echo "::error::the candidate ${candidate_fips} is not in the registry (is CI finished?)"
  exit 1
}
IFS=. read -r major minor _ <<<"$version"
{
  echo "version=${version}"
  echo "release_branch=release/v${major}.${minor}"
  echo "candidate=${candidate}"
  echo "candidate_fips=${candidate_fips}"
  echo "digest=sha256:$(sha256sum manifest.json | cut -d' ' -f1)"
  echo "digest_fips=sha256:$(sha256sum manifest_fips.json | cut -d' ' -f1)"
} >> "$GITHUB_OUTPUT"
