#!/usr/bin/env bash
# bin/release-merge.sh TAG: Publish, back-merge job. Merges main into develop and into every release branch above the
# tag: after v1.2.3 that is release/v1.3 and release/v2.0, never release/v1.2. Run in a clone with origin; needs gh,
# GH_TOKEN and GITHUB_REPOSITORY. Each merge commit is made by GitHub, so it is signed. A target keeps its own VERSION;
# any other conflict exits 1 with that target unmoved. A target that holds main already is left alone, so a run can
# be repeated.
set -euo pipefail
die() { echo "release-merge: $*" >&2; exit 1; }
[ $# = 1 ] || die "usage: release-merge.sh TAG"
tag=$1
line=${tag#v}
line=${line%.*}
git fetch -q origin "+refs/heads/*:refs/remotes/origin/*"
main=$(git rev-parse origin/main)
targets=(develop)
for branch in $(git for-each-ref --format='%(refname:strip=3)' 'refs/remotes/origin/release/*'); do
  branch_line=${branch#release/v}
  if [ "$branch_line" != "$line" ] && [ "$(printf '%s\n%s\n' "$line" "$branch_line" | sort -V | tail -n 1)" = "$branch_line" ]; then
    targets+=("$branch")
  fi
done

# its body is a subshell, so the cleanup below runs when one target is done, even when die ends it
merge_main_into() (
  target=$1
  tmp_branch=""
  message="Merge main into $target after $tag"
  tip=$(git rev-parse "origin/$target")
  if git merge-base --is-ancestor "$main" "$tip"; then
    echo "release-merge: $target already holds main"
    exit 0
  fi
  scratch=$(mktemp -d)
  trap '
    [ -z "$tmp_branch" ] || git -C "$scratch/tree" push -q origin --delete "$tmp_branch" > /dev/null 2>&1 || true
    git worktree remove --force "$scratch/tree" > /dev/null 2>&1 || true
    rm -rf "$scratch"
  ' EXIT
  git worktree add -q --detach "$scratch/tree" "$tip"
  cd "$scratch/tree"
  export GIT_AUTHOR_NAME=release-merge GIT_AUTHOR_EMAIL=release-merge@localhost
  export GIT_COMMITTER_NAME=release-merge GIT_COMMITTER_EMAIL=release-merge@localhost
  if ! git merge -q --no-ff --no-commit "$main" > /dev/null 2>&1; then
    conflicts=$(git diff --name-only --diff-filter=U)
    [ "$conflicts" = VERSION ] || die "main does not merge into $target: $(tr '\n' ' ' <<< "$conflicts")"
  fi
  git checkout -q "$tip" -- VERSION
  tree=$(git write-tree)
  # a vehicle commit only: it carries the tree to GitHub, which makes the commit that is kept
  vehicle=$(git commit-tree "$tree" -p "$tip" -p "$main" -m "$message")
  tmp_branch=release-merge-tmp/$vehicle
  git push -q origin "$vehicle:refs/heads/$tmp_branch" || { tmp_branch=""; die "origin refused the temporary branch"; }
  api=repos/$GITHUB_REPOSITORY
  new=$(gh api -X POST "$api/git/commits" -f message="$message" -f tree="$tree" \
    -f "parents[]=$tip" -f "parents[]=$main" --jq 'select(.verification.verified == true) | .sha') \
    || die "GitHub did not make the merge commit"
  [ -n "$new" ] || die "GitHub did not sign the merge commit"
  gh api -X PATCH "$api/git/refs/heads/$target" -f sha="$new" -F force=false > /dev/null \
    || die "origin refused the update of $target"
)

for target in "${targets[@]}"; do
  merge_main_into "$target"
done
