#!/usr/bin/env bash
# Release, merge job for a hotfix (REQ-REL-018-AC9): the released hotfix commit goes into main, then main into develop and into every release branch main does not hold yet.
#   bin/release-merge-hotfix.sh COMMIT      run in a clone with remote origin; author and committer come from the environment
# Each merge is bin/release-merge.sh's: main takes the hotfix's VERSION (incoming), develop and a release branch keep their own (keep). The first failure exits 1; what was merged before stays.
set -euo pipefail
[ $# = 1 ] || { echo "release-merge-hotfix: usage: release-merge-hotfix.sh COMMIT" >&2; exit 1; }
commit=$1
here=$(dirname "$0")
bash "$here/release-merge.sh" main "$commit" incoming "Merge hotfix ${commit:0:12} into main"
git fetch -q origin "+refs/heads/*:refs/remotes/origin/*"
main=$(git rev-parse origin/main)
targets=(develop)
for ref in $(git for-each-ref --format='%(refname:strip=3)' 'refs/remotes/origin/release/*'); do
  git merge-base --is-ancestor "origin/$ref" "$main" || targets+=("$ref")
done
for target in "${targets[@]}"; do
  bash "$here/release-merge.sh" "$target" "$main" keep "Merge main into $target after hotfix ${commit:0:12}"
done
