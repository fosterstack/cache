#!/usr/bin/env bash
# bin/release-tag-verify.sh vX.Y.Z, the name of the tag that started the run, in a clone with the tags and origin's branches.
# Writes ./candidate.json, or exits 1 with "release-tag-verify: <what>". Needs gh, skopeo and GITHUB_REPOSITORY.
set -euo pipefail
die() { echo "release-tag-verify: $*" >&2; exit 1; }
is_digest() { local hex=${1#sha256:}; [[ $1 == "sha256:$hex" && ${#hex} -eq 64 && $hex != *[!0123456789abcdef]* ]]; }
[ $# = 1 ] || die "usage: release-tag-verify.sh vX.Y.Z"
registry=ghcr.io/fosterstack/cache-candidates

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

git show origin/main:.github/policy/allowed_signers > "$scratch/signers" 2> /dev/null ||
  die "origin/main has no .github/policy/allowed_signers"
git show origin/main:.github/policy/github-web-flow.gpg > "$scratch/web-flow.gpg" 2> /dev/null ||
  die "origin/main has no .github/policy/github-web-flow.gpg"
git show origin/main:.github/policy/commit_signers.txt > "$scratch/commit_signers" 2> /dev/null ||
  die "origin/main has no .github/policy/commit_signers.txt"
cat "$scratch/signers" "$scratch/commit_signers" > "$scratch/all-signers"

# the commits, the CI runs and the candidate of $commit, which is the commit of $tag: writes candidate.json
check_commit() {
  # GitHub's key alone is in this keyring; a signature of any other gpg key finds no key and fails
  mkdir -m 700 "$scratch/gnupg"
  GNUPGHOME="$scratch/gnupg" gpg --batch --quiet --import "$scratch/web-flow.gpg" 2> /dev/null ||
    die "the pinned web-flow key does not import"
  local sha commits runs name out
  commits=$(git rev-list "origin/main..$commit" 2> /dev/null) ||
    die "cannot list the commits origin/main..$commit"
  for sha in $commits; do
    GNUPGHOME="$scratch/gnupg" git -c "gpg.ssh.allowedSignersFile=$scratch/all-signers" \
      verify-commit "$sha" > /dev/null 2>&1 \
      || die "commit $sha is not signed by an allowed or commit signer or by GitHub's web-flow key"
  done

  runs=$(gh api "repos/$GITHUB_REPOSITORY/commits/$commit/check-runs?per_page=100") ||
    die "cannot read the check runs of $commit"
  for name in "ci (amd64)" "ci (arm64)" candidate; do
    [ "$(jq --arg n "$name" \
      '[.check_runs[] | select(.name == $n and .status == "completed" and .conclusion == "success")] | length' \
      <<< "$runs")" -gt 0 ] \
      || die "the check run $name did not complete successfully on $commit"
  done

  # the candidate names, as CI builds them: x.y.z-g<first 12 lowercase hex of the commit>, and -fips
  candidate_digest() {
    if out=$(skopeo inspect --format '{{.Digest}}' "docker://$registry:$1" 2>&1); then
      is_digest "$out" || die "candidate $1 shows no digest: $out"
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

tag=$1
# accepts: v0.4.0, v12.3.30; refuses: 0.4.0, v0.4, v0.4.0-rc1, v01.2.3
rx='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
[[ "$tag" =~ $rx ]] || die "$tag is not a release tag vX.Y.Z"
line=${BASH_REMATCH[1]}.${BASH_REMATCH[2]} patch=${BASH_REMATCH[3]}
version=${tag#v}
commit=$(git rev-parse --verify -q "refs/tags/$tag^{commit}" || true)
[ -n "$commit" ] || die "$tag is not a tag of this clone"

if [ "$(git cat-file -t "refs/tags/$tag")" = tag ] &&
  git -c "gpg.ssh.allowedSignersFile=$scratch/signers" verify-tag "$tag" > /dev/null 2>&1; then
  # a maintainer's signed tag: the latest commit of the release branch
  [ "$(git rev-parse --verify -q "refs/remotes/origin/release/v$line" || true)" = "$commit" ] ||
    die "$tag is not on the latest commit of origin/release/v$line"
else
  # not a maintainer's: only an automated patch tag on the latest commit of one hotfix branch that holds main
  # Publish takes the manifest's reason from the tag's message, which a lightweight tag lacks
  [ "$(git cat-file -t "refs/tags/$tag")" = tag ] || die "$tag is not an annotated tag"
  hotfix=$(git for-each-ref --format='%(refname)' --points-at "$commit" "refs/remotes/origin/hotfix/*")
  [ -n "$hotfix" ] && [ "$(wc -l <<< "$hotfix")" -eq 1 ] ||
    die "$tag is not signed by a key origin/main's allowed_signers lists, and its commit is not the latest of exactly one hotfix branch"
  git merge-base --is-ancestor origin/main "$commit" || die "${hotfix#refs/remotes/} does not hold main's latest commit"
  main_version=$(git show origin/main:VERSION 2> /dev/null || true)
  [[ "v$main_version" =~ $rx ]] || die "main's VERSION is not x.y.z"
  [ "${BASH_REMATCH[1]}.${BASH_REMATCH[2]}" = "$line" ] && [ "$patch" -gt "${BASH_REMATCH[3]}" ] ||
    die "$tag is not a patch tag above main's $main_version"
  # tag-notes.py exits 1 for a signed tag or an empty message, 2 for a refused form; Publish needs a first line
  message=$(git cat-file tag "refs/tags/$tag" | python3 -I -B "$(dirname "$0")/tag-notes.py" tag-notes 2> /dev/null) ||
    die "$tag is signed by no listed key, or its message is empty or holds a form the notes refuse"
  [[ "${message%%$'\n'*}" =~ [^[:space:]] ]] || die "the first line of the message of $tag is blank"
fi
[ "$(git show "$commit:VERSION" 2> /dev/null || true)" = "$version" ] ||
  die "the version of $tag is not the VERSION file at $commit"
check_commit
