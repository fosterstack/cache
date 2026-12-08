#!/usr/bin/env bash
# Covers: v0.4 CI part 1, pieces V1-V2 — the VERSION file and .github/scripts/version.sh
# (the version a build of a commit gets)
# Rules (English first): VERSION is one line x.y.z. version.sh prints <VERSION>-g<hash> on develop, release/* and
# hotfix/*, 0.0.0-g<hash> on every other branch,
# refuses main and an unknown branch, refuses a bad VERSION by naming it, and is a valid semver always.
# The real VERSION is checked for its format only, never its value,
# so a bump on develop or a hotfix keeps this check green.
# Everything runs in scratch git repositories; the real repository is only read. Every check is also run against a
# broken copy, since a check that cannot fail proves nothing.
# Needs bash, git and python3.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d -t version-script.XXXXXX)
trap '[ -d "$work" ] && rm -rf -- "$work"' EXIT
pass=0; failn=0
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.test GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.test
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_AUTHOR_DATE="2026-01-01T00:00:00Z" GIT_COMMITTER_DATE="2026-01-01T00:00:00Z"
unset GITHUB_REF_NAME GITHUB_REF_TYPE GITHUB_EVENT_NAME || true
script="$root/.github/scripts/version.sh"
semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(\.(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?(\+([0-9a-zA-Z-]+(\.[0-9a-zA-Z-]+)*))?$'

# ---- V1: the VERSION file (CHECKED is the repository root to read, so a broken copy can be judged)
# --------------------------------
# v1check DIR: exit 0 when DIR/VERSION is exactly one line x.y.z
# (no v, no spaces, no CR, no leading zeros) with a final newline
v1check() {
  [ -f "$1/VERSION" ] || return 1
  [ "$(tail -c 1 "$1/VERSION" | od -An -c | tr -d ' ')" = '\n' ] || return 1
  [ "$(wc -l < "$1/VERSION")" = 1 ] || return 1
  grep -qxE '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)' "$1/VERSION"
}
v1() { # label content
  mkdir -p "$work/v1-$1"; printf -- "$2" > "$work/v1-$1/VERSION"
  if v1check "$work/v1-$1"
  then bad "V1 broken copy accepted: $1"
  else ok "V1 a VERSION that is $1 is refused by the check"
  fi
}
mkdir -p "$work/v1-good"; printf '0.4.0\n' > "$work/v1-good/VERSION"
if v1check "$work/v1-good"; then ok "V1 control: the check accepts a well-formed x.y.z plus a newline"
else bad "V1 control: the check refuses a good file"; fi
v1 nonewline '0.4.0'; v1 v-prefix 'v0.4.0\n'; v1 two-lines '0.4.0\n0.4.0\n'; v1 spaces '0.4.0 \n'
v1 leading-zero '0.04.0\n'; v1 empty ''; v1 crlf '0.4.0\r\n'
if v1check "$root"; then ok "V1 the real VERSION is one line x.y.z with a final newline"
else
  bad "V1 the real VERSION is not one line x.y.z plus a newline: $(od -c "$root/VERSION" 2>&1 | head -2 | tr '\n' ' ')"
fi

# ---- V2: version.sh
# -----------------------------------------------------------------------------------------------------------------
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
run() { local s=$1 d=$2
shift 2
( cd "$d" \
  && env -u GITHUB_REF_NAME -u GITHUB_REF_TYPE -u GITHUB_EVENT_NAME "$@" bash "$s" > "$work/out" 2> "$work/err" ) \
  && return 0 \
  || return $?
}
# v2 SCRIPT: all V2 checks against SCRIPT, printing one line per failed check (empty output means all hold)
v2() {
  local s=$1 d h r n
  for b in develop release/v0.4 hotfix/x; do
    d="$work/r-$$"; mkrepo "$d" "$b" '1.2.3\n'; h=$(git -C "$d" rev-parse --short=12 HEAD)
    run "$s" "$d" || echo "$b: exited $?"
    [ "$(cat "$work/out")" = "1.2.3-g$h" ] || echo "$b: printed '$(cat "$work/out")', want 1.2.3-g$h"
    [ "$(wc -l < "$work/out")" = 1 ] || echo "$b: stdout is not one line"
  done
  # GITHUB_REF_NAME wins over the current branch
  d="$work/r-$$"; mkrepo "$d" scratch '1.2.3\n'; h=$(git -C "$d" rev-parse --short=12 HEAD)
  run "$s" "$d" GITHUB_REF_NAME=release/v0.4 || echo "env release: exited $?"
  [ "$(cat "$work/out")" = "1.2.3-g$h" ] || echo "env release: printed '$(cat "$work/out")'"
  run "$s" "$d" GITHUB_REF_NAME=feature/z || echo "env feature: exited $?"
  [ "$(cat "$work/out")" = "0.0.0-g$h" ] || echo "env feature: printed '$(cat "$work/out")'"
  # every other branch is 0.0.0, and VERSION is not read (it is missing, or garbage)
  for b in feature/x bugfix/y dependabot/go_modules/z somebranch; do
    for v in NONE 'junk\n\n'; do
      d="$work/r-$$"; mkrepo "$d" "$b" "$v"; h=$(git -C "$d" rev-parse --short=12 HEAD)
      run "$s" "$d" || echo "$b ($v): exited $?"
      [ "$(cat "$work/out")" = "0.0.0-g$h" ] || echo "$b ($v): printed '$(cat "$work/out")', want 0.0.0-g$h"
      [ "$(wc -l < "$work/out")" = 1 ] || echo "$b: stdout is not one line"
    done
  done
  # main never builds (as the current branch and as GITHUB_REF_NAME)
  d="$work/r-$$"; mkrepo "$d" main '1.2.3\n'
  if run "$s" "$d"; then echo "main: exit 0"; else r=$?; [ "$r" = 1 ] || echo "main: exit $r, want 1"; fi
  cat "$work/out" "$work/err" | grep -qiE 'main.*never build|never build.*main' \
    || echo "main: the message does not say main never builds: $(cat "$work/err")"
  [ ! -s "$work/out" ] || echo "main: wrote to stdout"
  d="$work/r-$$"; mkrepo "$d" scratch '1.2.3\n'
  if run "$s" "$d" GITHUB_REF_NAME=main; then echo "main by GITHUB_REF_NAME: exit 0"; fi
  # no branch known: detached HEAD, or an empty name
  d="$work/r-$$"; mkrepo "$d" develop '1.2.3\n'; git -C "$d" checkout -q --detach
  if run "$s" "$d"; then echo "detached: exit 0, printed '$(cat "$work/out")'"; fi
  [ ! -s "$work/out" ] || echo "detached: wrote to stdout"
  if run "$s" "$d" GITHUB_REF_NAME=; then echo "empty GITHUB_REF_NAME on a detached HEAD: exit 0"; fi
  # a bad VERSION on develop, release/* and hotfix/*: exit 1, the file is named, nothing on stdout
  for b in develop release/v0.4 hotfix/x; do
    n=0
    for v in NONE '' '\n' '1.2.3\n4.5.6\n' '1.2.3\n\n' 'v1.2.3\n' ' 1.2.3\n' '1.2.3 \n' \
      '1. 2.3\n' '01.2.3\n' '1.02.3\n' '1.2.03\n' \
      '1.2.3.4\n' 'a.b.c\n' '1.2\n' '1.2.x\n' '-1.2.3\n' '1.2.3-rc1\n' '1.2.3+b\n'
    do
      n=$((n + 1)); d="$work/r-$$"; mkrepo "$d" "$b" "$v"
      run "$s" "$d" && r=0 || r=$?
      if [ "$r" = 0 ]; then echo "$b VERSION case $n ($v): exit 0, printed '$(cat "$work/out")'"; continue; fi
      [ "$r" = 1 ] || echo "$b VERSION case $n: exit $r, want 1"
      grep -q 'VERSION' "$work/err" "$work/out" || echo "$b VERSION case $n: the message does not name VERSION"
      [ ! -s "$work/out" ] || echo "$b VERSION case $n: wrote to stdout"
    done
  done
}
# a repo whose short hash has a leading zero, and one whose short hash is digits only (every success case is a valid
# semver)
mkhash() { # DIR PATTERN: add commits on develop until the 12-hex short hash matches PATTERN
  local d=$1 pat=$2 i=0 c
  mkrepo "$d" develop '1.2.3\n'
  t=$(git -C "$d" rev-parse 'HEAD^{tree}')
  while [ "$i" -lt 20000 ]; do
    i=$((i + 1)); c=$(git -C "$d" commit-tree "$t" -m "n$i")
    if [[ "${c:0:12}" =~ $pat ]]; then git -C "$d" update-ref refs/heads/develop "$c"; return 0; fi
  done
  return 1
}
v2semver() { # SCRIPT: the semver checks, one line per failure
  local s=$1 d h
  for pat in '^0' '^[0-9]{12}$'; do
    d="$work/r-hash-$$"; rm -rf "$d"
    mkhash "$d" "$pat" || { echo "could not build a commit with a hash like $pat"; continue; }
    h=$(git -C "$d" rev-parse --short=12 HEAD)
    run "$s" "$d" || echo "hash $h: exited $?"
    [[ "$(cat "$work/out")" =~ $semver ]] || echo "hash $h: '$(cat "$work/out")' is not a valid semver"
    [ "$(cat "$work/out")" = "1.2.3-g$h" ] || echo "hash $h: printed '$(cat "$work/out")'"
  done
  d="$work/r-$$"; mkrepo "$d" feature/q NONE
  run "$s" "$d" || echo "feature: exited $?"
  [[ "$(cat "$work/out")" =~ $semver ]] || echo "feature: '$(cat "$work/out")' is not a valid semver"
}
out=$(v2 "$script" 2>&1 || true)
if [ -z "$out" ]
then ok "V2 version.sh: every branch kind, main, no branch, and every bad VERSION behave as the table says"
else bad "V2 version.sh: $(echo "$out" | head -8 | tr '\n' '|')"
fi
out=$(v2semver "$script" 2>&1 || true)
if [ -z "$out" ]
then ok "V2 version.sh: the output is a valid semver, also with a hash of digits only or with a leading zero"
else bad "V2 version.sh semver: $(echo "$out" | head -8 | tr '\n' '|')"
fi

# the two starts of Release build the commit a tag or a dispatch names: the version is VERSION's, whatever the ref's
# name says
v2start() { # SCRIPT: one line per failed check
  local s=$1 d h r start
  # each start is a list of env words: a pushed tag, and a dispatch (a hotfix start is a dispatch whose ref name is
  # main)
  local starts=("GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v9.9.9" "GITHUB_REF_TYPE=tag GITHUB_REF_NAME=main"
    "GITHUB_EVENT_NAME=workflow_dispatch GITHUB_REF_NAME=main"
    "GITHUB_EVENT_NAME=workflow_dispatch GITHUB_REF_NAME=feature/x"
    "GITHUB_EVENT_NAME=workflow_dispatch GITHUB_REF_NAME=release/v9.9")
  for start in "${starts[@]}"; do
    for b in develop main feature/x; do
      d="$work/r-$$"; mkrepo "$d" "$b" '1.2.3\n'
      run "$s" "$d" $start || echo "$start on $b: exited $?"
      [ "$(cat "$work/out")" = "1.2.3" ] || echo "$start on $b: printed '$(cat "$work/out")', want 1.2.3"
    done
    d="$work/r-$$"; mkrepo "$d" develop 'junk\n'
    run "$s" "$d" $start && r=0 || r=$?
    [ "$r" = 1 ] || echo "$start with a bad VERSION: exit $r, want 1"
    grep -q 'VERSION' "$work/err" || echo "$start with a bad VERSION: the message does not name VERSION"
    [ ! -s "$work/out" ] || echo "$start with a bad VERSION: wrote to stdout"
    d="$work/r-$$"; mkrepo "$d" develop NONE
    run "$s" "$d" $start && echo "$start with no VERSION: exit 0, printed '$(cat "$work/out")'"
  done
  # a plain push event on main still refuses, and a push of a branch is unchanged
  d="$work/r-$$"; mkrepo "$d" main '1.2.3\n'
  run "$s" "$d" GITHUB_EVENT_NAME=push GITHUB_REF_TYPE=branch GITHUB_REF_NAME=main \
    && echo "push on main: exit 0, printed '$(cat "$work/out")'"
  d="$work/r-$$"; mkrepo "$d" develop '1.2.3\n'; h=$(git -C "$d" rev-parse --short=12 HEAD)
  run "$s" "$d" GITHUB_EVENT_NAME=push GITHUB_REF_TYPE=branch GITHUB_REF_NAME=develop \
    || echo "push on develop: exited $?"
  [ "$(cat "$work/out")" = "1.2.3-g$h" ] || echo "push on develop: printed '$(cat "$work/out")', want 1.2.3-g$h"
}
out=$(v2start "$script" 2>&1 || true)
if [ -z "$out" ]
then ok "V2 version.sh: a tag start or a dispatch start prints VERSION alone, never the ref name; pushes are unchanged"
else bad "V2 version.sh starts: $(echo "$out" | head -8 | tr '\n' '|')"
fi

# broken copies of the script: each must make v2 or v2semver report a line
mkdir -p "$work/mut"
mutant() { # NAME SED-EXPRESSION CHECKFN; the sed expression rewrites a copy of the real script, or a stand-in when the real one is not there yet
  local name=$1 expr=$2 fn=$3 res
  sed "$expr" "$work/mut/good.sh" > "$work/mut/$name.sh"
  if cmp -s "$work/mut/good.sh" "$work/mut/$name.sh"
  then bad "V2 mutant $name did not change the script (an edit moved its anchor)"
  return
  fi
  res=$({ $fn "$work/mut/$name.sh" 2>&1 || true; } | head -n 1) || true
  if [ -n "$res" ]
  then ok "V2 a broken script is refused: $name"
  else bad "V2 a broken script was accepted: $name"
  fi
}
# the good reference the mutants start from: a minimal correct script written here, proven against the same checks first
cat > "$work/mut/good.sh" <<'SH'
set -euo pipefail
branch=${GITHUB_REF_NAME:-$(git branch --show-current)}
hash=$(git rev-parse --short=12 HEAD)
case "$branch" in
  '') echo "version.sh: no branch" >&2; exit 1 ;;
  main) echo "version.sh: main never builds" >&2; exit 1 ;;
  develop|release/*|hotfix/*)
    [ -f VERSION ] && version=$(cat VERSION) && [ "$(wc -l < VERSION)" = 1 ] && [[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
      { echo "version.sh: VERSION is not one line of x.y.z" >&2; exit 1; }
    echo "$version-g$hash" ;;
  *) echo "0.0.0-g$hash" ;;
esac
SH
out=$({ v2 "$work/mut/good.sh"; v2semver "$work/mut/good.sh"; } 2>&1 || true)
if [ -z "$out" ]
then ok "V2 control: the reference script passes every check"
else bad "V2 control: the reference script fails: $(echo "$out" | head -4 | tr '\n' '|')"
fi
mutant no-g 's/-g\$hash/-$hash/g' v2semver
mutant hash-length 's/--short=12/--short=8/' v2
mutant main-allowed 's/^  main) .*$/  main) echo "$branch" ;;/' v2
mutant feature-reads-file 's/^  \*) echo "0.0.0-g\$hash" ;;/  *) echo "$(cat VERSION)-g$hash" ;;/' v2
mutant leading-zero-allowed 's/(0|\[1-9\]\[0-9\]\*)\\\.(0|\[1-9\]\[0-9\]\*)\\\.(0|\[1-9\]\[0-9\]\*)/[0-9]+\\.[0-9]+\\.[0-9]+/' v2
mutant two-lines-allowed 's/ \&\& \[ "\$(wc -l < VERSION)" = 1 \]//' v2
mutant env-ignored 's/\${GITHUB_REF_NAME:-\$(git branch --show-current)}/$(git branch --show-current)/' v2
mutant no-branch-ok "s/^  '') .*$/  '') echo \"0.0.0-g\$hash\" ;;/" v2
mutant bad-version-silent 's/{ echo "version.sh: VERSION is not one line of x.y.z" >&2; exit 1; }/{ echo "version.sh: bad" >\&2; exit 1; }/' v2
mutant release-not-versioned 's/develop|release\/\*|hotfix\/\*)/develop|hotfix\/*)/' v2
mutant hotfix-not-versioned 's/develop|release\/\*|hotfix\/\*)/develop|release\/*)/' v2

echo "version-script: $pass passed, $failn failed"
[ "$failn" = 0 ]
