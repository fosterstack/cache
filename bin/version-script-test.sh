#!/usr/bin/env bash
# Tests .github/scripts/version.sh in scratch repositories; the real VERSION is checked for format, not value.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d -t version-script.XXXXXX)
trap '[ -d "$work" ] && rm -rf -- "$work"' EXIT
pass=0; failn=0
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.test GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.test
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_AUTHOR_DATE="2026-01-01T00:00:00Z" \
    GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"
unset GITHUB_REF_NAME GITHUB_REF_TYPE GITHUB_EVENT_NAME || true
script="$root/.github/scripts/version.sh"

d=$work/repo

# v1check DIR: exit 0 when DIR/VERSION is exactly one line x.y.z
# (no v, no spaces, no CR, no leading zeros) with a final newline
v1check() {
  [ -f "$1/VERSION" ] || return 1
  [ -z "$(tail -c 1 "$1/VERSION")" ] || return 1
  [ "$(wc -l < "$1/VERSION")" = 1 ] || return 1
  grep -qxE '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)' "$1/VERSION"
}
if v1check "$root"; then ok "V1 the real VERSION is one line x.y.z with a final newline"
else
  bad "V1 the real VERSION is not one line x.y.z plus a newline: $(od -c "$root/VERSION" 2>&1 | head -2 | tr '\n' ' ')"
fi

# mkrepo DIR BRANCH VERSION-CONTENT-or-NONE: DIR is a repo with one commit, HEAD on BRANCH, and a VERSION file
# (untracked, as the script only reads the file) with that content;
# called again for the same DIR it only moves HEAD and rewrites VERSION, which keeps the many cases cheap
mkrepo() {
  local d=$1 b=$2
  if [ ! -d "$d/.git" ]; then
    git init -q -b scratch "$d"; echo x > "$d/a.txt"; git -C "$d" add -A; git -C "$d" commit -q -m one
  fi
  git -C "$d" checkout -q --detach; git -C "$d" branch -q -f "$b" HEAD; git -C "$d" symbolic-ref HEAD "refs/heads/$b"
  rm -f "$d/VERSION"; if [ "$3" != NONE ]; then printf -- "$3" > "$d/VERSION"; fi
}
# run SCRIPT DIR [ENV...]: stdout to $work/out, stderr to $work/err, exit status returned
run() {
  local s=$1 d=$2
  shift 2
  ( cd "$d" \
    && env -u GITHUB_REF_NAME -u GITHUB_REF_TYPE -u GITHUB_EVENT_NAME "$@" bash "$s" > "$work/out" 2> "$work/err" )
}
# v2 SCRIPT: all V2 checks against SCRIPT, printing one line per failed check (empty output means all hold)
v2() {
  local s=$1 h r n
  for b in develop release/v0.4 hotfix/x; do
    mkrepo "$d" "$b" '1.2.3\n'; h=$(git -C "$d" rev-parse --short=12 HEAD)
    run "$s" "$d" || echo "$b: exited $?"
    [ "$(cat "$work/out")" = "1.2.3-g$h" ] || echo "$b: printed '$(cat "$work/out")', want 1.2.3-g$h"
    [ "$(wc -l < "$work/out")" = 1 ] || echo "$b: stdout is not one line"
  done
  # GITHUB_REF_NAME wins over the current branch
  mkrepo "$d" scratch '1.2.3\n'; h=$(git -C "$d" rev-parse --short=12 HEAD)
  run "$s" "$d" GITHUB_REF_NAME=release/v0.4 || echo "env release: exited $?"
  [ "$(cat "$work/out")" = "1.2.3-g$h" ] || echo "env release: printed '$(cat "$work/out")'"
  run "$s" "$d" GITHUB_REF_NAME=feature/z || echo "env feature: exited $?"
  [ "$(cat "$work/out")" = "0.0.0-g$h" ] || echo "env feature: printed '$(cat "$work/out")'"
  # every other branch is 0.0.0, and VERSION is not read (it is missing, or garbage)
  for b in feature/x bugfix/y dependabot/go_modules/z somebranch; do
    for v in NONE 'junk\n\n'; do
      mkrepo "$d" "$b" "$v"; h=$(git -C "$d" rev-parse --short=12 HEAD)
      run "$s" "$d" || echo "$b ($v): exited $?"
      [ "$(cat "$work/out")" = "0.0.0-g$h" ] || echo "$b ($v): printed '$(cat "$work/out")', want 0.0.0-g$h"
      [ "$(wc -l < "$work/out")" = 1 ] || echo "$b: stdout is not one line"
    done
  done
  # main never builds (as the current branch and as GITHUB_REF_NAME)
  mkrepo "$d" main '1.2.3\n'
  if run "$s" "$d"; then echo "main: exit 0"; else r=$?; [ "$r" = 1 ] || echo "main: exit $r, want 1"; fi
  cat "$work/out" "$work/err" | grep -qF 'main never builds' \
    || echo "main: the message does not say main never builds: $(cat "$work/err")"
  [ ! -s "$work/out" ] || echo "main: wrote to stdout"
  mkrepo "$d" scratch '1.2.3\n'
  if run "$s" "$d" GITHUB_REF_NAME=main; then echo "main by GITHUB_REF_NAME: exit 0"; fi
  # no branch known: detached HEAD, or an empty name
  mkrepo "$d" develop '1.2.3\n'; git -C "$d" checkout -q --detach
  if run "$s" "$d"; then echo "detached: exit 0, printed '$(cat "$work/out")'"; fi
  [ ! -s "$work/out" ] || echo "detached: wrote to stdout"
  if run "$s" "$d" GITHUB_REF_NAME=; then echo "empty GITHUB_REF_NAME on a detached HEAD: exit 0"; fi
  # a bad VERSION on develop, release/* and hotfix/*: exit 1, the file is named, nothing on stdout
  for b in develop release/v0.4 hotfix/x; do
    n=0
    for v in NONE '' '\n' '1.2.3' '1.2.3\r\n' '1.2.3\n4.5.6\n' '1.2.3\n\n' 'v1.2.3\n' ' 1.2.3\n' '1.2.3 \n' \
      '1. 2.3\n' '01.2.3\n' '1.02.3\n' '1.2.03\n' \
      '1.2.3.4\n' 'a.b.c\n' '1.2\n' '1.2.x\n' '-1.2.3\n' '1.2.3-rc1\n' '1.2.3+b\n'
    do
      n=$((n + 1)); mkrepo "$d" "$b" "$v"
      run "$s" "$d" && r=0 || r=$?
      if [ "$r" = 0 ]; then echo "$b VERSION case $n ($v): exit 0, printed '$(cat "$work/out")'"; continue; fi
      [ "$r" = 1 ] || echo "$b VERSION case $n: exit $r, want 1"
      grep -q 'VERSION' "$work/err" "$work/out" || echo "$b VERSION case $n: the message does not name VERSION"
      [ ! -s "$work/out" ] || echo "$b VERSION case $n: wrote to stdout"
    done
  done
}
out=$(v2 "$script" 2>&1 || true)
if [ -z "$out" ]
then ok "V2 version.sh: every branch kind, main, no branch, and every bad VERSION behave as the table says"
else bad "V2 version.sh: $(echo "$out" | head -8 | tr '\n' '|')"
fi

# Release's start is a pushed tag, a vX.Y.Z tag: the version is VERSION's, whatever the
# tag's name says. A dispatch is no start: it follows the branch rules like any other event.
v2start() { # SCRIPT: one line per failed check
  local s=$1 h r start
  local starts=("GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v9.9.9" "GITHUB_REF_TYPE=tag GITHUB_REF_NAME=main"
    "GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v1.1.2")
  for start in "${starts[@]}"; do
    for b in develop main feature/x; do
      mkrepo "$d" "$b" '1.2.3\n'
      run "$s" "$d" $start || echo "$start on $b: exited $?"
      [ "$(cat "$work/out")" = "1.2.3" ] || echo "$start on $b: printed '$(cat "$work/out")', want 1.2.3"
    done
    mkrepo "$d" develop 'junk\n'
    run "$s" "$d" $start && r=0 || r=$?
    [ "$r" = 1 ] || echo "$start with a bad VERSION: exit $r, want 1"
    grep -q 'VERSION' "$work/err" || echo "$start with a bad VERSION: the message does not name VERSION"
    [ ! -s "$work/out" ] || echo "$start with a bad VERSION: wrote to stdout"
    mkrepo "$d" develop NONE
    run "$s" "$d" $start && echo "$start with no VERSION: exit 0, printed '$(cat "$work/out")'"
  done
  # a dispatch is no start: on main it refuses, on a feature branch it prints the branch's version
  mkrepo "$d" main '1.2.3\n'
  run "$s" "$d" GITHUB_EVENT_NAME=workflow_dispatch GITHUB_REF_NAME=main \
    && echo "dispatch on main: exit 0, printed '$(cat "$work/out")'"
  grep -q 'main never builds' "$work/err" || echo "dispatch on main: the message is not 'main never builds'"
  mkrepo "$d" feature/x '1.2.3\n'; h=$(git -C "$d" rev-parse --short=12 HEAD)
  run "$s" "$d" GITHUB_EVENT_NAME=workflow_dispatch GITHUB_REF_NAME=feature/x || echo "dispatch on feature/x: exited $?"
  [ "$(cat "$work/out")" = "0.0.0-g$h" ] || echo "dispatch on feature/x: printed '$(cat "$work/out")', want 0.0.0-g$h"
  # a plain push event on main still refuses, and a push of a branch is unchanged
  mkrepo "$d" main '1.2.3\n'
  run "$s" "$d" GITHUB_EVENT_NAME=push GITHUB_REF_TYPE=branch GITHUB_REF_NAME=main \
    && echo "push on main: exit 0, printed '$(cat "$work/out")'"
  mkrepo "$d" develop '1.2.3\n'; h=$(git -C "$d" rev-parse --short=12 HEAD)
  run "$s" "$d" GITHUB_EVENT_NAME=push GITHUB_REF_TYPE=branch GITHUB_REF_NAME=develop \
    || echo "push on develop: exited $?"
  [ "$(cat "$work/out")" = "1.2.3-g$h" ] || echo "push on develop: printed '$(cat "$work/out")', want 1.2.3-g$h"
}
out=$(v2start "$script" 2>&1 || true)
if [ -z "$out" ]
then ok "V2 version.sh: a tag start prints VERSION alone, a dispatch follows the branch rules, pushes are unchanged"
else bad "V2 version.sh starts: $(echo "$out" | head -8 | tr '\n' '|')"
fi

nextpatch() {
  local s=$1 o=$work/origin.git r v
  git init -q --bare "$o"
  mkrepo "$work/next" develop '1.2.3\n'; git -C "$work/next" remote add origin "$o"
  is() {
    ( cd "$work/next" && bash "$s" next-patch > "$work/out" 2> "$work/err" ) || echo "$1: exited $?"
    [ "$(cat "$work/out")" = "$1" ] || echo "printed '$(cat "$work/out")', want $1"
  }
  refuses() {
    ( cd "$work/next" && bash "$s" next-patch > "$work/out" 2> "$work/err" ) && echo "$1: exit 0"
    [ ! -s "$work/out" ] || echo "$1: wrote to stdout"
  }
  is 1.2.4
  for r in v1.2.9 v1.2.10 v1.2.2 v1.2.30-rc1 v1.3.40 v11.2.50; do
    git -C "$work/next" push -q origin "HEAD:refs/tags/$r"
  done
  is 1.2.11
  printf '1.2.20\n' > "$work/next/VERSION"; is 1.2.21
  for v in '' '1.2.3' '1.2.3\n\n' 'v1.2.3\n' '1.2\n' '01.2.3\n'; do
    printf -- "$v" > "$work/next/VERSION"; refuses "VERSION '$v'"
  done
  rm "$work/next/VERSION"; refuses "no VERSION"
  printf '1.2.3\n' > "$work/next/VERSION"; git -C "$work/next" remote set-url origin "$work/gone.git"
  refuses "unreadable tags"
}
out=$(nextpatch "$script" 2>&1 || true)
if [ -z "$out" ]
then ok "V3 version.sh next-patch: above VERSION and every tag of its x.y; refuses a bad VERSION and unreadable tags"
else bad "V3 version.sh next-patch: $(echo "$out" | head -8 | tr '\n' '|')"
fi

echo "version-script: $pass passed, $failn failed"
[ "$failn" = 0 ]
