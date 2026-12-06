#!/usr/bin/env bash
# Release, first job (REQ-REL-017-AC3 to AC8): checks the owner's tag, the commits behind it and the candidate before any job that holds a key starts.
#   bin/release-tag-verify.sh vX.Y.Z      run in a clone that has the tags and the remote branches (remote origin)
# The tag is the owner's: annotated, signed by a key listed in origin/main's .github/policy/allowed_signers, on the latest commit of origin/release/vX.Y, and its
# version is the VERSION file at that commit. Every commit in origin/main..tag is signed by such a key or by GitHub's web-flow key pinned in
# origin/main:.github/policy/github-web-flow.gpg. Both files are read from origin/main, never from the tag's own tree. The commit's two CI check runs passed, and
# the candidate CI built for it is in the private registry (the name of the candidate is piece 5's: REQ-REL-017 notes).
# Needs gh and skopeo (the runner's own) and GITHUB_REPOSITORY. Exit 0 and ./candidate.json, or exit 1 and one stderr line "release-tag-verify: <what>".
set -euo pipefail
die() { echo "release-tag-verify: $*" >&2; exit 1; }
[ $# = 1 ] || die "usage: release-tag-verify.sh vX.Y.Z"
tag=$1
[[ "$tag" =~ ^v([0-9]+\.[0-9]+)\.[0-9]+$ ]] || die "$tag is not a release tag vX.Y.Z"
line=${BASH_REMATCH[1]}
version=${tag#v}
registry=ghcr.io/fosterstack/cache-candidates

scratch=$(mktemp -d)
[ -n "$scratch" ] && [ -d "$scratch" ] || die "no scratch directory"
trap 'rm -rf "$scratch"' EXIT

[ "$(git cat-file -t "refs/tags/$tag" 2> /dev/null)" = tag ] || die "$tag is not an annotated tag"
git show origin/main:.github/policy/allowed_signers > "$scratch/signers" 2> /dev/null || die "origin/main has no .github/policy/allowed_signers"
git show origin/main:.github/policy/github-web-flow.gpg > "$scratch/web-flow.gpg" 2> /dev/null || die "origin/main has no .github/policy/github-web-flow.gpg"
git -c "gpg.ssh.allowedSignersFile=$scratch/signers" verify-tag "$tag" > /dev/null 2>&1 || die "$tag is not signed by a key origin/main's allowed_signers lists"

commit=$(git rev-parse "refs/tags/$tag^{commit}")
branch=release/v$line
[ "$(git rev-parse --verify -q "refs/remotes/origin/$branch" || true)" = "$commit" ] || die "$tag is not on the latest commit of origin/$branch"
[ "$(git show "$commit:VERSION" 2> /dev/null || true)" = "$version" ] || die "the version of $tag is not the VERSION file at $commit"

# GitHub's key alone is in this keyring; a signature of any other gpg key finds no key and fails
mkdir -m 700 "$scratch/gnupg"
GNUPGHOME="$scratch/gnupg" gpg --batch --quiet --import "$scratch/web-flow.gpg" 2> /dev/null || die "the pinned web-flow key does not import"
for sha in $(git rev-list "origin/main..$commit"); do
  GNUPGHOME="$scratch/gnupg" git -c "gpg.ssh.allowedSignersFile=$scratch/signers" verify-commit "$sha" > /dev/null 2>&1 \
    || die "commit $sha is not signed by an allowed signer or by GitHub's web-flow key"
done

runs=$(gh api "repos/$GITHUB_REPOSITORY/commits/$commit/check-runs?per_page=100") || die "cannot read the check runs of $commit"
for name in "ci (amd64)" "ci (arm64)"; do
  [ "$(jq --arg n "$name" '[.check_runs[] | select(.name == $n and .status == "completed" and .conclusion == "success")] | length' <<< "$runs")" -gt 0 ] \
    || die "the check run $name did not complete successfully on $commit"
done

# the candidate names are REQ-REL-017's assumption of piece 5: x.y.z-g<7 hex of the commit>, and -fips
candidate_digest() {
  local out
  if out=$(skopeo inspect --format '{{.Digest}}' "docker://$registry:$1" 2>&1); then
    [[ "$out" =~ ^sha256:[0-9a-f]{64}$ ]] || die "candidate $1 shows no digest: $out"
    echo "$out"
  elif [[ "$out" == *"manifest unknown"* || "$out" == *"not found"* ]]; then die "candidate $1 is not in $registry"
  else die "cannot read candidate $1: $(tr '\n' ' ' <<< "$out")"; fi
}
base="$version-g${commit:0:7}"
production=$(candidate_digest "$base")
fips=$(candidate_digest "$base-fips")

jq -n --arg tag "$tag" --arg commit "$commit" --arg version "$version" --arg production "$production" --arg fips "$fips" \
  '{tag: $tag, commit: $commit, version: $version, production: $production, fips: $fips}' > candidate.json
