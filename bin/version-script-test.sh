#!/usr/bin/env bash
# Covers: v0.4 CI part 1, pieces V1-V4 — the VERSION file, .github/scripts/version.sh (the version a build of a commit gets), and the VERSION merge rule of .gitattributes
# Rules (English first): VERSION is one line x.y.z. version.sh prints <VERSION>-g<hash> on develop, release/* and hotfix/*, 0.0.0-g<hash> on every other branch,
# refuses main and an unknown branch, refuses a bad VERSION by naming it, and is a valid semver always. `VERSION merge=ours` keeps develop's and a release branch's own VERSION
# (with `git config merge.ours.driver true`), and a merge into main (no driver, -X theirs) takes the incoming one.
# Everything runs in scratch git repositories; the real repository is only read. Every check is also run against a broken copy, since a check that cannot fail proves nothing.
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
unset GITHUB_REF_NAME || true
script="$root/.github/scripts/version.sh"
semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(\.(0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?(\+([0-9a-zA-Z-]+(\.[0-9a-zA-Z-]+)*))?$'

# ---- V1: the VERSION file (CHECKED is the repository root to read, so a broken copy can be judged) --------------------------------
# v1check DIR: exit 0 when DIR/VERSION is exactly one line x.y.z with a final newline, and its content is 0.4.0
v1check() {
  [ -f "$1/VERSION" ] || return 1
  [ "$(tail -c 1 "$1/VERSION" | od -An -c | tr -d ' ')" = '\n' ] || return 1
  [ "$(wc -l < "$1/VERSION")" = 1 ] || return 1
  grep -qxE '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)' "$1/VERSION" || return 1
  [ "$(cat "$1/VERSION")" = 0.4.0 ]
}
v1() { # label content
  mkdir -p "$work/v1-$1"; printf -- "$2" > "$work/v1-$1/VERSION"
  if v1check "$work/v1-$1"; then bad "V1 broken copy accepted: $1"; else ok "V1 a VERSION that is $1 is refused by the check"; fi
}
mkdir -p "$work/v1-good"; printf '0.4.0\n' > "$work/v1-good/VERSION"
if v1check "$work/v1-good"; then ok "V1 control: the check accepts '0.4.0' plus a newline"; else bad "V1 control: the check refuses a good file"; fi
v1 nonewline '0.4.0'; v1 v-prefix 'v0.4.0\n'; v1 two-lines '0.4.0\n0.4.0\n'; v1 spaces '0.4.0 \n'; v1 other-version '0.4.1\n'; v1 leading-zero '0.04.0\n'; v1 empty ''; v1 crlf '0.4.0\r\n'
if v1check "$root"; then ok "V1 the real VERSION is one line 0.4.0 with a final newline"; else bad "V1 the real VERSION is not exactly '0.4.0' plus a newline: $(od -c "$root/VERSION" 2>&1 | head -2 | tr '\n' ' ')"; fi

# ---- V2: version.sh -----------------------------------------------------------------------------------------------------------------
# mkrepo DIR BRANCH VERSION-CONTENT-or-NONE: DIR is a repo with one commit, HEAD on BRANCH, and a VERSION file (untracked, as the script only reads the file) with that content;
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
run() { local s=$1 d=$2; shift 2; ( cd "$d" && env -u GITHUB_REF_NAME "$@" bash "$s" > "$work/out" 2> "$work/err" ) && return 0 || return $?; }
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
  cat "$work/out" "$work/err" | grep -qiE 'main.*never build|never build.*main' || echo "main: the message does not say main never builds: $(cat "$work/err")"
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
    for v in NONE '' '\n' '1.2.3\n4.5.6\n' '1.2.3\n\n' 'v1.2.3\n' ' 1.2.3\n' '1.2.3 \n' '1. 2.3\n' '01.2.3\n' '1.02.3\n' '1.2.03\n' '1.2.3.4\n' 'a.b.c\n' '1.2\n' '1.2.x\n' '-1.2.3\n' '1.2.3-rc1\n' '1.2.3+b\n'; do
      n=$((n + 1)); d="$work/r-$$"; mkrepo "$d" "$b" "$v"
      run "$s" "$d" && r=0 || r=$?
      if [ "$r" = 0 ]; then echo "$b VERSION case $n ($v): exit 0, printed '$(cat "$work/out")'"; continue; fi
      [ "$r" = 1 ] || echo "$b VERSION case $n: exit $r, want 1"
      grep -q 'VERSION' "$work/err" "$work/out" || echo "$b VERSION case $n: the message does not name VERSION"
      [ ! -s "$work/out" ] || echo "$b VERSION case $n: wrote to stdout"
    done
  done
}
# a repo whose short hash has a leading zero, and one whose short hash is digits only (every success case is a valid semver)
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
out=$(v2 "$script" 2>&1 || true); if [ -z "$out" ]; then ok "V2 version.sh: every branch kind, main, no branch, and every bad VERSION behave as the table says"; else bad "V2 version.sh: $(echo "$out" | head -8 | tr '\n' '|')"; fi
out=$(v2semver "$script" 2>&1 || true); if [ -z "$out" ]; then ok "V2 version.sh: the output is a valid semver, also with a hash of digits only or with a leading zero"; else bad "V2 version.sh semver: $(echo "$out" | head -8 | tr '\n' '|')"; fi

# broken copies of the script: each must make v2 or v2semver report a line
mkdir -p "$work/mut"
mutant() { # NAME SED-EXPRESSION CHECKFN; the sed expression rewrites a copy of the real script, or a stand-in when the real one is not there yet
  local name=$1 expr=$2 fn=$3 res
  sed "$expr" "$work/mut/good.sh" > "$work/mut/$name.sh"
  if cmp -s "$work/mut/good.sh" "$work/mut/$name.sh"; then bad "V2 mutant $name did not change the script (an edit moved its anchor)"; return; fi
  res=$({ $fn "$work/mut/$name.sh" 2>&1 || true; } | head -n 1) || true
  if [ -n "$res" ]; then ok "V2 a broken script is refused: $name"; else bad "V2 a broken script was accepted: $name"; fi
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
if [ -z "$out" ]; then ok "V2 control: the reference script passes every check"; else bad "V2 control: the reference script fails: $(echo "$out" | head -4 | tr '\n' '|')"; fi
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

# ---- V3: .gitattributes -------------------------------------------------------------------------------------------------------------
# v3check DIR: DIR/.gitattributes holds the line `VERSION merge=ours` and a comment that says the four things
v3check() {
  local f=$1/.gitattributes c
  [ -f "$f" ] || { echo "no .gitattributes"; return 1; }
  grep -qxE 'VERSION[[:space:]]+merge=ours' "$f" || { echo "no line 'VERSION merge=ours'"; return 1; }
  c=$(grep -E '^#' "$f")
  grep -qF 'git config merge.ours.driver true' <<< "$c" || { echo "the comment does not give the command git config merge.ours.driver true"; return 1; }
  grep -qi 'develop' <<< "$c" || { echo "the comment does not say what a merge into develop does"; return 1; }
  grep -qi 'release' <<< "$c" || { echo "the comment does not say what a merge into a release branch does"; return 1; }
  grep -qi 'main' <<< "$c" || { echo "the comment does not say what a merge into main does"; return 1; }
  grep -qiE 'incoming|theirs' <<< "$c" || { echo "the comment does not say that main takes the incoming VERSION"; return 1; }
  grep -qiE 'keeps?' <<< "$c" || { echo "the comment does not say keep"; return 1; }
  grep -qi 'git does not know' <<< "$c" || { echo "the comment does not say why the driver must be set"; return 1; }
}
mkdir -p "$work/v3-good"; { echo '# a merge into develop keeps develop VERSION; a merge into a release branch keeps the release branch VERSION; a merge into main takes the incoming VERSION'; echo '# the merge automation runs git config merge.ours.driver true first: git does not know the driver otherwise'; echo 'VERSION merge=ours'; } > "$work/v3-good/.gitattributes"
if v3check "$work/v3-good" > /dev/null; then ok "V3 control: the check accepts a well-formed .gitattributes"; else bad "V3 control: $(v3check "$work/v3-good")"; fi
v3mut() { # NAME SED
  mkdir -p "$work/v3-$1"; sed "$2" "$work/v3-good/.gitattributes" > "$work/v3-$1/.gitattributes"
  if v3check "$work/v3-$1" > /dev/null; then bad "V3 broken copy accepted: $1"; else ok "V3 a broken .gitattributes is refused: $1"; fi
}
v3mut no-rule '/^VERSION/d'; v3mut wrong-driver 's/merge=ours/merge=union/'; v3mut no-command 's/git config merge.ours.driver true/set the driver/'
v3mut no-develop 's/develop/dev/g'; v3mut no-main 's/main/trunk/g'; v3mut no-why 's/git does not know/it is needed/'; v3mut no-incoming 's/incoming/new/g'
v3mut rule-commented 's/^VERSION/# VERSION/'
if out=$(v3check "$root"); then ok "V3 the real .gitattributes has the VERSION rule and the comment"; else bad "V3 the real .gitattributes: $out"; fi

# ---- V4: the merge scenarios, in scratch repos (the attribute file is the real one, or the stand-in for a broken-copy run) ----------
# Each scenario changes VERSION on both sides, and one more file on both sides, so only VERSION is special.
# setup: DIR ATTRFILE; commit helper g DIR MSG FILE CONTENT
g() { local d=$1 m=$2 f=$3 c=$4; mkdir -p "$d/$(dirname "$f")"; printf -- "$c" > "$d/$f"; git -C "$d" add -A; git -C "$d" commit -q -m "$m"; }
base() { # DIR ATTRFILE: develop with .gitattributes, VERSION 0.3.0, a shared text file of ten lines
  git init -q -b develop "$1"; cp "$2" "$1/.gitattributes"
  g "$1" base VERSION '0.3.0\n'
  g "$1" shared shared.txt 'l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\n'
}
edit() { # DIR LINE-NUMBER: change one line of shared.txt
  sed -i "$2s/.*/changed$2/" "$1/shared.txt"; git -C "$1" add -A; git -C "$1" commit -q -m "edit line $2"
}
# scenario NAME ATTRFILE DRIVER(yes|no): prints one line per failed expectation; empty means all held
scn_a() { local d="$work/sa-$1"; rm -rf "$d"; base "$d" "$2"; [ "$3" = yes ] && git -C "$d" config merge.ours.driver true
  git -C "$d" checkout -q -b release/v0.4; g "$d" "release 0.4.0" VERSION '0.4.0\n'; edit "$d" 10; g "$d" "release only" rel.txt 'r\n'
  git -C "$d" checkout -q develop; g "$d" "develop 0.5.0" VERSION '0.5.0\n'; edit "$d" 1; g "$d" "develop only" dev.txt 'd\n'
  git -C "$d" merge -q --no-edit release/v0.4 > "$work/mout" 2>&1 || echo "a: the merge of release/v0.4 into develop stopped: $(head -c 200 "$work/mout")"
  [ "$(cat "$d/VERSION")" = 0.5.0 ] || echo "a: develop's VERSION is '$(cat "$d/VERSION")', want 0.5.0"
  [ -f "$d/rel.txt" ] && [ -f "$d/dev.txt" ] && [ "$(sed -n 1p "$d/shared.txt")" = changed1 ] && [ "$(sed -n 10p "$d/shared.txt")" = changed10 ] || echo "a: the other files were not merged from both sides"
  [ -z "$(git -C "$d" status --porcelain)" ] || echo "a: the tree is not clean after the merge"; }
scn_b() { local d="$work/sb-$1"; rm -rf "$d"; base "$d" "$2"; [ "$3" = yes ] && git -C "$d" config merge.ours.driver true
  git -C "$d" checkout -q -b main; g "$d" "release 0.4.0" VERSION '0.4.0\n'; edit "$d" 10; g "$d" "hotfix 0.4.1" VERSION '0.4.1\n'; g "$d" "main only" m.txt 'm\n'
  git -C "$d" checkout -q develop; g "$d" "develop 0.5.0" VERSION '0.5.0\n'; edit "$d" 1; g "$d" "develop only" dev.txt 'd\n'
  git -C "$d" merge -q --no-edit main > "$work/mout" 2>&1 || echo "b: the merge of main into develop stopped: $(head -c 200 "$work/mout")"
  [ "$(cat "$d/VERSION")" = 0.5.0 ] || echo "b: develop's VERSION is '$(cat "$d/VERSION")', want 0.5.0"
  [ -f "$d/m.txt" ] && [ "$(sed -n 10p "$d/shared.txt")" = changed10 ] && [ "$(sed -n 1p "$d/shared.txt")" = changed1 ] || echo "b: the other files were not merged from both sides"; }
scn_c() { local d="$work/sc-$1" kind; for kind in bugfix main; do rm -rf "$d"; base "$d" "$2"; [ "$3" = yes ] && git -C "$d" config merge.ours.driver true
  git -C "$d" checkout -q -b release/v0.4
  if [ "$kind" = bugfix ]; then git -C "$d" checkout -q -b bugfix/y; g "$d" "bugfix touches VERSION" VERSION '0.4.1\n'; edit "$d" 10; g "$d" "bugfix only" bug.txt 'b\n'; git -C "$d" checkout -q release/v0.4
  else git -C "$d" checkout -q -b main; g "$d" "main 0.4.1" VERSION '0.4.1\n'; edit "$d" 10; g "$d" "main only" bug.txt 'b\n'; git -C "$d" checkout -q release/v0.4; fi
  g "$d" "release 0.4.0" VERSION '0.4.0\n'; edit "$d" 1; g "$d" "release only" rel.txt 'r\n'
  git -C "$d" merge -q --no-edit "$([ "$kind" = bugfix ] && echo bugfix/y || echo main)" > "$work/mout" 2>&1 || echo "c ($kind): the merge into release/v0.4 stopped: $(head -c 200 "$work/mout")"
  [ "$(cat "$d/VERSION")" = 0.4.0 ] || echo "c ($kind): the release branch's VERSION is '$(cat "$d/VERSION")', want 0.4.0"
  [ -f "$d/bug.txt" ] && [ -f "$d/rel.txt" ] && [ "$(sed -n 10p "$d/shared.txt")" = changed10 ] && [ "$(sed -n 1p "$d/shared.txt")" = changed1 ] || echo "c ($kind): the other files were not merged from both sides"
  done; }
# d: into main, NO driver, -X theirs. main has no VERSION, or an older one that main itself changed since the base
scn_d() { local d="$work/sd-$1" kind; for kind in none older; do rm -rf "$d"
  git init -q -b main "$d"; cp "$2" "$d/.gitattributes"; g "$d" base shared.txt 'l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\n'
  if [ "$kind" = older ]; then g "$d" "old version" VERSION '0.3.0\n'; fi
  git -C "$d" checkout -q -b release/v0.4; g "$d" "release 0.4.0" VERSION '0.4.0\n'; edit "$d" 10; g "$d" "release only" rel.txt 'r\n'
  git -C "$d" checkout -q main; [ "$kind" = older ] && g "$d" "main bumps its own" VERSION '0.3.5\n'; edit "$d" 1; g "$d" "main only" m.txt 'm\n'
  git -C "$d" merge -q --no-edit -X theirs release/v0.4 > "$work/mout" 2>&1 || echo "d ($kind): the merge of release/v0.4 into main stopped: $(head -c 200 "$work/mout")"
  [ "$(cat "$d/VERSION" 2>/dev/null)" = 0.4.0 ] || echo "d ($kind): main's VERSION is '$(cat "$d/VERSION" 2>/dev/null)', want 0.4.0"
  [ -f "$d/rel.txt" ] && [ -f "$d/m.txt" ] || echo "d ($kind): the other files were not merged from both sides"
  # hotfix: branched from main, its first commit changes VERSION; main moves on meanwhile
  git -C "$d" checkout -q -b hotfix/x; g "$d" "hotfix 0.4.1" VERSION '0.4.1\n'; g "$d" "hotfix fix" fix.txt 'f\n'
  git -C "$d" checkout -q main; g "$d" "main moves" m2.txt 'm2\n'
  git -C "$d" merge -q --no-edit -X theirs hotfix/x > "$work/mout" 2>&1 || echo "d ($kind): the merge of hotfix/x into main stopped: $(head -c 200 "$work/mout")"
  [ "$(cat "$d/VERSION")" = 0.4.1 ] || echo "d ($kind): main's VERSION after the hotfix is '$(cat "$d/VERSION")', want 0.4.1"
  [ -f "$d/fix.txt" ] && [ -f "$d/m2.txt" ] || echo "d ($kind): the hotfix and main's own file were not both kept"
  done; }
real_attr="$root/.gitattributes"
# a stand-in .gitattributes the broken runs start from, so they do not depend on the real file existing
printf 'VERSION merge=ours\n' > "$work/attr-good"
: > "$work/attr-none"; printf 'VERSION merge=union\n' > "$work/attr-union"
for s in a b c; do
  fn=scn_$s
  out=$($fn real "$real_attr" yes 2>&1 || true)
  if [ -z "$out" ]; then ok "V4($s) with the real .gitattributes and the driver set, the merge keeps the branch's own VERSION and merges the other files"; else bad "V4($s) real: $(echo "$out" | head -4 | tr '\n' '|')"; fi
  out=$($fn ctl "$work/attr-good" yes 2>&1 || true)
  if [ -z "$out" ]; then ok "V4($s) control: the stand-in rule passes the scenario"; else bad "V4($s) control: $(echo "$out" | head -3 | tr '\n' '|')"; fi
  out=$($fn nodriver "$work/attr-good" no 2>&1 || true)
  if [ -n "$out" ]; then ok "V4($s) without the driver the merge stops or changes VERSION (so the driver is what keeps it)"; else bad "V4($s) the scenario passes without the driver: it proves nothing"; fi
  out=$($fn norule "$work/attr-none" yes 2>&1 || true)
  if [ -n "$out" ]; then ok "V4($s) without the .gitattributes rule the scenario fails"; else bad "V4($s) the scenario passes without the rule: it proves nothing"; fi
  out=$($fn union "$work/attr-union" yes 2>&1 || true)
  if [ -n "$out" ]; then ok "V4($s) a different merge setting for VERSION fails the scenario"; else bad "V4($s) the scenario passes with merge=union"; fi
done
out=$(scn_d real "$real_attr" 2>&1 || true)
if [ -z "$out" ]; then ok "V4(d) a merge into main with no driver and -X theirs takes the release's VERSION, then the hotfix's"; else bad "V4(d) real: $(echo "$out" | head -4 | tr '\n' '|')"; fi
out=$(scn_d ctl "$work/attr-none" 2>&1 || true)
if [ -z "$out" ]; then ok "V4(d) control: the scenario passes with the stand-in file"; else bad "V4(d) control: $(echo "$out" | head -3 | tr '\n' '|')"; fi
# the scenario is not about the driver alone: with the driver SET, a merge into main would keep main's VERSION, which main must not do
dd="$work/d-driver"; rm -rf "$dd"
out=$( { git init -q -b main "$dd"; cp "$real_attr" "$dd/.gitattributes"; git -C "$dd" config merge.ours.driver true; g "$dd" base shared.txt 'a\n'; g "$dd" "main old" VERSION '0.3.0\n'
  git -C "$dd" checkout -q -b release/v0.4; g "$dd" rel VERSION '0.4.0\n'; git -C "$dd" checkout -q main; g "$dd" "main bump" VERSION '0.3.5\n'
  git -C "$dd" merge -q --no-edit -X theirs release/v0.4 > /dev/null 2>&1 || true; cat "$dd/VERSION"; } 2>&1 )
if [ "$out" = 0.3.5 ]; then ok "V4(d) with the driver set a merge into main would keep main's VERSION (so main's merge must run without it)"; else bad "V4(d) driver-set probe printed '$out'"; fi

echo "version-script: $pass passed, $failn failed"
[ "$failn" = 0 ]
