#!/usr/bin/env bash
# The first step of the hotfix flow (a hotfix branch is cut from main):
#
#   create-hotfix.sh NAME DIR
#
# Makes the worktree DIR on a new branch hotfix/NAME from the main commit it fetches, sets its VERSION to
# the next patch number (version.sh next-patch), and runs refresh.sh there so the locks are current. It makes no
# commit and pushes nothing: creating the branch runs no workflow, and the caller commits and signs. Run it inside a
# clone, with the repository root as the working directory, and with a registry login that may write the archive.
#
# Exit codes: 0 ok, 2 refused (bad input), otherwise refresh.sh's own (1 verification failed, 3 the Wolfi signing key changed).
set -euo pipefail

SELF=create-hotfix.sh
here=$(cd "$(dirname "$0")" && pwd)
die() { echo "$SELF: $1" >&2; exit "${2:-2}"; }

[ $# -eq 2 ] || die "usage: $SELF NAME DIR"
name=$1
case $2 in /*) dir=$2;; *) dir=$PWD/$2;; esac
case $name in
  ''|-*|*[!a-z0-9-]*) die "NAME must be lower-case letters, digits and hyphens, and not start with a hyphen";;
esac
[ ! -e "$dir" ] || die "$dir already exists"

# FETCH_HEAD is the commit just fetched: a single-branch clone has no origin/main, and an old one is not main now
git fetch --quiet origin main
main=$(git rev-parse --verify 'FETCH_HEAD^{commit}')
git worktree add --quiet "$dir" -b "hotfix/$name" "$main"
undo() { git worktree remove --force "$dir"; git branch -D "hotfix/$name" > /dev/null; }
next=$(cd "$dir" && bash "$here/version.sh" next-patch) || { undo; exit 2; }
echo "$next" > "$dir/VERSION"
rc=0
(cd "$dir" && "$here/refresh.sh" --repo-dir "$dir" >&2) || rc=$?
if [ "$rc" != 0 ]; then
  undo
  exit "$rc"
fi
echo "$dir"
echo "$next"
