#!/usr/bin/env bash
# Release, merge job (REQ-REL-017-AC13, AC14): one merge commit into TARGET, pushed without force.
#   bin/release-merge.sh TARGET SOURCE_COMMIT incoming|keep MESSAGE      run in a clone with remote origin; author and committer come from the environment
# The merge commit has TARGET's tip as first parent and SOURCE_COMMIT as second. A VERSION that both sides changed is taken from the source (incoming, the
# release into main) or kept from the target (keep, main into develop). Any other conflict, and a push origin refuses, exit 1 with nothing pushed.
# A target that already holds the source is left alone (exit 0), so a run can be started again.
set -euo pipefail
[ $# = 4 ] || { echo "release-merge: usage: release-merge.sh TARGET SOURCE_COMMIT incoming|keep MESSAGE" >&2; exit 1; }
target=$1 source=$2 mode=$3 message=$4
case "$mode" in
  incoming) side=--theirs ;;
  keep) side=--ours ;;
  *) echo "release-merge: the mode is incoming or keep, not $mode" >&2; exit 1 ;;
esac
git fetch -q origin "+refs/heads/$target:refs/remotes/origin/$target"
if git merge-base --is-ancestor "$source" "origin/$target"; then
  echo "release-merge: $target already holds $source"
  exit 0
fi
scratch=$(mktemp -d)
[ -n "$scratch" ] && [ -d "$scratch" ] || { echo "release-merge: no scratch directory" >&2; exit 1; }
trap 'git worktree remove --force "$scratch/tree" > /dev/null 2>&1 || true; rm -rf "$scratch"' EXIT
git worktree add -q --detach "$scratch/tree" "origin/$target"
cd "$scratch/tree"
if ! git merge -q --no-ff --no-commit "$source" > /dev/null 2>&1; then
  [ "$(git diff --name-only --diff-filter=U)" = VERSION ] || { echo "release-merge: $source does not merge into $target: $(git diff --name-only --diff-filter=U | tr '\n' ' ')" >&2; exit 1; }
  git checkout -q "$side" -- VERSION
  git add VERSION
fi
git commit -q -m "$message"
git push -q origin "HEAD:refs/heads/$target" || { echo "release-merge: origin refused the push to $target" >&2; exit 1; }
