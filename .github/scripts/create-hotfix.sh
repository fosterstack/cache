#!/usr/bin/env bash
# The first step of the hotfix flow (docs/ratify/2026-12-03-cicd-gitflow-v04.md, "Hotfixes"):
#
#   create-hotfix.sh NAME DIR
#
# Makes the worktree DIR on a new branch hotfix/NAME from the main commit it fetches, sets its VERSION to
# main's x.y.z+1, and runs refresh.sh there so the locks are current. It makes no commit and pushes nothing: creating
# the branch runs no workflow, and the caller commits and signs. Run it inside a clone, with the repository root as
# the working directory, and with a registry login that may write the archive.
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
raw=$(git show "$main:VERSION" 2>/dev/null; echo x) && [ "$raw" != x ] || die "main has no VERSION file"
version=${raw%x}   # the command substitution would eat trailing blank lines: the x keeps them
version=${version%$'\n'}
case $version in *$'\n'*) die "main's VERSION must be one line";; esac
IFS=. read -r major minor patch _ <<< "$version"
for n in "$major" "$minor" "$patch"; do
  case $n in 0|[1-9]*) ;; *) die "main's VERSION is not x.y.z";; esac
  case $n in *[!0-9]*) die "main's VERSION is not x.y.z";; esac
done
[ "$major.$minor.$patch" = "$version" ] || die "main's VERSION is not x.y.z"
next=$major.$minor.$((patch + 1))

git worktree add --quiet "$dir" -b "hotfix/$name" "$main"
undo() { git worktree remove --force "$dir"; git branch -D "hotfix/$name" > /dev/null; }
echo "$next" > "$dir/VERSION"
rc=0
(cd "$dir" && "$here/refresh.sh" --repo-dir "$dir" >&2) || rc=$?
if [ "$rc" != 0 ]; then
  undo
  exit "$rc"
fi
echo "$dir"
echo "$next"
