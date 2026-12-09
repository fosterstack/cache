#!/usr/bin/env bash
# Release, first job (REQ-REL-017-AC3 to AC8, REQ-REL-018-AC4 to AC7): checks the tag, the commits behind it and the
# candidate before any job that holds a key starts.
#   bin/release-tag-verify.sh vX.Y.Z                the owner's signed tag; run in a clone that has the tags and the
#                                                   remote branches (remote origin)
#   bin/release-tag-verify.sh --hotfix hotfix/NAME  the same checks on a hotfix branch, before its tag exists (the
#                                                   hotfix start of Release)
# The owner's tag is annotated, signed by a key listed in origin/main's .github/policy/allowed_signers, on the latest
# commit of origin/release/vX.Y, and its version is the VERSION file at that commit. A hotfix is the latest commit of
# an origin/hotfix/NAME branch that holds main's tip and whose VERSION is main's with the patch raised by one; the
# signing job makes its tag later. Every commit in origin/main..commit is signed by an allowed signer, a commit signer
# (origin/main:.github/policy/commit_signers.txt, the lanes' key: it never signs a tag) or GitHub's web-flow key
# pinned in origin/main:.github/policy/github-web-flow.gpg. The signer files are read from origin/main, never from
# the tag's own tree.
# The commit's two CI check runs passed, and the candidate CI built for it is in the private registry (its name is
# x.y.z-g<12 hex>).
# Needs gh and skopeo (the runner's own) and GITHUB_REPOSITORY. Exit 0 and ./candidate.json, which holds the tag and
# the commit the run releases, or exit 1 and one stderr line "release-tag-verify: <what>".
set -euo pipefail
die() { echo "release-tag-verify: $*" >&2; exit 1; }
{ [ $# = 1 ] && [ "$1" != --hotfix ]; } || { [ $# = 2 ] && [ "$1" = --hotfix ]; } ||
  die "usage: release-tag-verify.sh vX.Y.Z | --hotfix hotfix/NAME"
registry=ghcr.io/fosterstack/cache-candidates

scratch=$(mktemp -d)
[ -n "$scratch" ] && [ -d "$scratch" ] || die "no scratch directory"
trap 'rm -rf "$scratch"' EXIT

git show origin/main:.github/policy/allowed_signers > "$scratch/signers" 2> /dev/null ||
  die "origin/main has no .github/policy/allowed_signers"
git show origin/main:.github/policy/github-web-flow.gpg > "$scratch/web-flow.gpg" 2> /dev/null ||
  die "origin/main has no .github/policy/github-web-flow.gpg"
git show origin/main:.github/policy/commit_signers.txt > "$scratch/commit_signers" 2> /dev/null ||
  die "origin/main has no .github/policy/commit_signers.txt"
cat "$scratch/signers" "$scratch/commit_signers" > "$scratch/commit-signers"

# the facts of a hotfix branch, before any tag: sets branch, commit, version, tag
hotfix_facts() {
  branch=$1
  # accepts: hotfix/cve-1.2, hotfix/a_b; refuses: hotfix/, hotfix/-x, release/v0.4, hotfix/a/b
  [[ "$branch" =~ ^hotfix/[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "$branch is not a hotfix branch hotfix/NAME"
  commit=$(git rev-parse --verify -q "refs/remotes/origin/$branch" || true)
  [ -n "$commit" ] || die "origin/$branch does not exist"
  git merge-base --is-ancestor origin/main "$commit" || die "origin/$branch does not hold main's latest commit"
  # accepts: 0.4.1, 12.0.30; refuses: 0.4, 01.2.3, v0.4.1
  local rx='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' main_version
  main_version=$(git show origin/main:VERSION 2> /dev/null || true)
  [[ "$main_version" =~ $rx ]] || die "main's VERSION is not x.y.z"
  version=${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((BASH_REMATCH[3] + 1))
  [ "$(git show "$commit:VERSION" 2> /dev/null || true)" = "$version" ] ||
    die "the VERSION of origin/$branch is not main's $main_version with the patch raised by one ($version)"
  tag=v$version
}

# the commits, the CI runs and the candidate of $commit, which is the commit of $tag: writes candidate.json
check_commit() {
  # GitHub's key alone is in this keyring; a signature of any other gpg key finds no key and fails
  mkdir -m 700 "$scratch/gnupg"
  GNUPGHOME="$scratch/gnupg" gpg --batch --quiet --import "$scratch/web-flow.gpg" 2> /dev/null ||
    die "the pinned web-flow key does not import"
  local sha runs name out
  for sha in $(git rev-list "origin/main..$commit"); do
    GNUPGHOME="$scratch/gnupg" git -c "gpg.ssh.allowedSignersFile=$scratch/commit-signers" \
      verify-commit "$sha" > /dev/null 2>&1 \
      || die "commit $sha is not signed by an allowed or commit signer or by GitHub's web-flow key"
  done

  runs=$(gh api "repos/$GITHUB_REPOSITORY/commits/$commit/check-runs?per_page=100") ||
    die "cannot read the check runs of $commit"
  for name in "ci (amd64)" "ci (arm64)"; do
    [ "$(jq --arg n "$name" \
      '[.check_runs[] | select(.name == $n and .status == "completed" and .conclusion == "success")] | length' \
      <<< "$runs")" -gt 0 ] \
      || die "the check run $name did not complete successfully on $commit"
  done

  # the candidate names, as CI builds them: x.y.z-g<first 12 lowercase hex of the commit>, and -fips
  candidate_digest() {
    if out=$(skopeo inspect --format '{{.Digest}}' "docker://$registry:$1" 2>&1); then
      # accepts: sha256:<64 lowercase hex>; refuses: sha256:ABC..., an error message
      [[ "$out" =~ ^sha256:[0-9a-f]{64}$ ]] || die "candidate $1 shows no digest: $out"
      echo "$out"
    elif [[ "$out" == *"manifest unknown"* || "$out" == *"not found"* ]]; then die "candidate $1 is not in $registry"
    else die "cannot read candidate $1: $(tr '\n' ' ' <<< "$out")"; fi
  }
  local base production fips
  base="$version-g${commit:0:12}"
  production=$(candidate_digest "$base")
  fips=$(candidate_digest "$base-fips")

  jq -n --arg tag "$tag" --arg commit "$commit" --arg version "$version" --arg production "$production" \
    --arg fips "$fips" \
    '{tag: $tag, commit: $commit, version: $version, production: $production, fips: $fips}' > candidate.json
}

if [ "$1" = --hotfix ]; then
  hotfix_facts "$2"
  # a tag an earlier failed run left is the retry's: the signing job reuses it. One that names another commit, or has
  # a published release, is refused.
  if [ -n "$(git rev-parse --verify -q "refs/tags/$tag" || true)" ]; then
    [ "$(git rev-parse "refs/tags/$tag^{commit}")" = "$commit" ] ||
      die "the tag $tag names another commit than origin/$branch"
    # only a 404 means "no published release" (a draft is not found either): any other failure must not let a release
    # be made twice
    if answer=$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/$tag" 2>&1 > /dev/null); then
      die "the tag $tag has a published release"
    fi
    [[ "$answer" == *"HTTP 404"* ]] || die "the release of the tag $tag cannot be read: $answer"
  fi
  check_commit
  exit 0
fi

given=$1
tag=$given
# accepts: v0.4.0, v12.3.30; refuses: 0.4.0, v0.4, v0.4.0-rc1
[[ "$tag" =~ ^v([0-9]+\.[0-9]+)\.[0-9]+$ ]] || die "$tag is not a release tag vX.Y.Z"
line=${BASH_REMATCH[1]}
version=${tag#v}

[ "$(git cat-file -t "refs/tags/$tag" 2> /dev/null)" = tag ] || die "$tag is not an annotated tag"
commit=$(git rev-parse "refs/tags/$tag^{commit}")
git -c "gpg.ssh.allowedSignersFile=$scratch/signers" verify-tag "$tag" > /dev/null 2>&1 \
  || die "$tag is not signed by a key origin/main's allowed_signers lists"
# the latest commit of the release branch, the version of its VERSION file
branch=release/v$line
[ "$(git rev-parse --verify -q "refs/remotes/origin/$branch" || true)" = "$commit" ] ||
  die "$tag is not on the latest commit of origin/$branch"
[ "$(git show "$commit:VERSION" 2> /dev/null || true)" = "$version" ] ||
  die "the version of $tag is not the VERSION file at $commit"
check_commit
