#!/usr/bin/env bash
# Release, merge job (REQ-REL-017-AC13, AC14): one merge commit into TARGET, made by GitHub,
# so it is signed and release-tag-verify.sh accepts it.
#   bin/release-merge.sh TARGET SOURCE_COMMIT incoming|keep MESSAGE
# Run in a clone with remote origin; needs gh, GH_TOKEN and GITHUB_REPOSITORY.
# The commit has TARGET's tip as first parent and SOURCE_COMMIT as second. After every merge VERSION
# comes from one side: the source (incoming, the release into main) or the target's own (keep, main
# into develop). Any other conflict, a commit GitHub does not sign and a refused update exit 1 with
# the target unmoved. A target that already holds the source is left alone (exit 0), so a run can be
# started again.
# The merge is made in a scratch tree and pushed to a temporary branch (no protection rule matches
# its name) so GitHub has the tree; the API then makes the commit that is kept.
set -euo pipefail
die() { echo "release-merge: $*" >&2; exit 1; }
[ $# = 4 ] || die "usage: release-merge.sh TARGET SOURCE_COMMIT incoming|keep MESSAGE"
target=$1 source=$2 mode=$3 message=$4
case "$mode" in
  incoming | keep) ;;
  *) die "the mode is incoming or keep, not $mode" ;;
esac
git fetch -q origin "+refs/heads/$target:refs/remotes/origin/$target"
if git merge-base --is-ancestor "$source" "origin/$target"; then
  echo "release-merge: $target already holds $source"
  exit 0
fi
tip=$(git rev-parse "origin/$target")
[ "$mode" = incoming ] && version_from=$source || version_from=$tip
scratch=$(mktemp -d)
[ -n "$scratch" ] && [ -d "$scratch" ] || die "no scratch directory"
tmp_branch=""
cleanup() {
  [ -z "$tmp_branch" ] || git -C "$scratch/tree" push -q origin --delete "$tmp_branch" > /dev/null 2>&1 || true
  git worktree remove --force "$scratch/tree" > /dev/null 2>&1 || true
  rm -rf "$scratch"
}
trap cleanup EXIT
git worktree add -q --detach "$scratch/tree" "$tip"
cd "$scratch/tree"
if ! git merge -q --no-ff --no-commit "$source" > /dev/null 2>&1; then
  conflicts=$(git diff --name-only --diff-filter=U)
  [ "$conflicts" = VERSION ] || die "$source does not merge into $target: $(tr '\n' ' ' <<< "$conflicts")"
fi
git checkout -q "$version_from" -- VERSION
tree=$(git write-tree)
# a vehicle commit only: it carries the tree to GitHub, which makes the commit that is kept
vehicle=$(git -c user.name=release-merge -c user.email=release-merge@localhost \
  commit-tree "$tree" -p "$tip" -p "$source" -m "$message")
tmp_branch=release-merge-tmp/$vehicle
git push -q origin "$vehicle:refs/heads/$tmp_branch" || { tmp_branch=""; die "origin refused the temporary branch"; }
api=repos/$GITHUB_REPOSITORY
new=$(gh api -X POST "$api/git/commits" -f message="$message" -f tree="$tree" \
  -f "parents[]=$tip" -f "parents[]=$source" --jq 'select(.verification.verified == true) | .sha') \
  || die "GitHub did not make the merge commit"
[ -n "$new" ] || die "GitHub did not sign the merge commit"
gh api -X PATCH "$api/git/refs/heads/$target" -f sha="$new" -F force=false > /dev/null \
  || die "origin refused the update of $target"
