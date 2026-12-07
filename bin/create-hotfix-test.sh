#!/usr/bin/env bash
# proves: REQ-REFRESH-001-AC45
# Tests of .github/scripts/create-hotfix.sh NAME DIR: it makes the worktree DIR on the new branch hotfix/NAME from origin/main, writes the next patch
# version to DIR/VERSION and runs refresh.sh on it; it commits nothing, pushes nothing and reads no token. Every case runs in a throwaway git
# repository built in a scratch folder with a bare repository as its origin; refresh.sh is a stub that records how it was called, so nothing
# here needs the network. The origin refuses every push (a hook), so a push cannot hide: it fails the case and leaves a marker.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT
pass=0 failn=0
ok()  { pass=$((pass+1)); }
bad() { failn=$((failn+1)); echo "FAIL [$1] $2"; }
t() { local ac=$1 d=$2; shift 2; if "$@" >"$work/out" 2>&1; then ok; else bad "$ac" "$d"; fi; }
# the throwaway repositories never read the user's git configuration, and no token of the real environment can leak into them
export HOME="$work/home" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.test GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.test
mkdir -p "$HOME"
W="$work/w"; O="$W/origin.git"; C="$W/caller"
SCRIPT=.github/scripts/create-hotfix.sh
SENTINEL=SENTINELTOKEN123

# the stub refresh.sh: records its arguments, its working directory and the VERSION it finds in the --repo-dir,
# leaves a change there, writes to stdout and stderr, exits STUB_RC
cat >"$work/refresh-stub.sh" <<'S'
#!/bin/bash
dir=
for a in "$@"; do [ "$prev" = --repo-dir ] 2>/dev/null && dir=$a; prev=$a; done
{ echo "args: $*"; echo "cwd: $(pwd)"; echo "version: $(cat "$dir/VERSION" 2>/dev/null)"; } >>"$STUB_LOG"
mkdir -p "$dir/build/locks" && echo refreshed >"$dir/build/locks/x.lock"
echo "stub refresh.sh: exit ${STUB_RC:-0}" >&2
echo "stub refresh.sh stdout noise"   # a leak of refresh.sh's stdout into the script's stdout would show
exit "${STUB_RC:-0}"
S
# a gh that must never be called
mkdir -p "$W" "$work/fakebin"
printf '#!/bin/bash\necho "gh $*" >>"%s/gh.log"\nexit 1\n' "$work" >"$work/fakebin/gh"; chmod +x "$work/fakebin/gh"

# world VERSION-TEXT (printf format; - means main has no VERSION file): origin, a seed clone that fills main and develop, and the caller's clone:
# on develop with a commit of its own, made BEFORE main moves on, so the caller's origin/main is stale
world() {
  rm -rf "$W" "$work/gh.log" "$work/stub.log" "$work/push.marker"; mkdir -p "$W"
  git init -q --bare "$O" && git --git-dir="$O" symbolic-ref HEAD refs/heads/main
  git init -q "$W/seed" && git -C "$W/seed" symbolic-ref HEAD refs/heads/main \
    && git -C "$W/seed" remote add origin "$O" || return 1
  ( cd "$W/seed" && mkdir -p .github/scripts && cp "$work/refresh-stub.sh" .github/scripts/refresh.sh \
    && cp "$root/$SCRIPT" "$SCRIPT" && chmod +x .github/scripts/refresh.sh "$SCRIPT" && printf '9.9.9\n' >VERSION \
    && git add -A && git commit -q -m seed && git push -q origin main \
    && git checkout -q -b develop && echo d >develop-only \
    && git add -A && git commit -q -m develop && git push -q origin develop ) || return 1
  git clone -q "$O" "$C" 2>/dev/null && ( cd "$C" && git checkout -q develop && echo c >caller-only \
    && git add -A && git commit -q -m local ) || return 1
  ( cd "$W/seed" && git checkout -q main && { [ "$1" = - ] && git rm -q VERSION || printf -- "$1" >VERSION; } \
    && git add -A && git commit -q -m version && git push -q origin main ) || return 1
  printf '#!/bin/bash\necho push >>"%s/push.marker"\nexit 1\n' "$work" >"$O/hooks/pre-receive"; chmod +x "$O/hooks/pre-receive"
}
# hotfix NAME DIR [VAR=value...]: runs the script in the caller's clone; the output is in $work/o and $work/e, the exit code in $work/rc
hotfix() {
  local name=$1 dir=$2; shift 2
  ( cd "$C" && env STUB_LOG="$work/stub.log" GH_TOKEN=$SENTINEL GITHUB_TOKEN=$SENTINEL PATH="$work/fakebin:$PATH" \
    "$@" bash "$SCRIPT" "$name" "$dir" ) >"$work/o" 2>"$work/e"
  echo $? >"$work/rc"
}
rc() { cat "$work/rc"; }
origin_refs() { git --git-dir="$O" for-each-ref | sha256sum; }
local_refs() { git -C "$C" for-each-ref refs/heads refs/tags | sha256sum; }
nothing_made() {   # nothing_made DIR: no directory, no hotfix branch, one worktree, no stub call, no push, no gh call
  [ ! -e "$1" ] && [ -z "$(git -C "$C" branch --list 'hotfix/*')" ] && [ "$(git -C "$C" worktree list | wc -l)" = 1 ] \
    && [ ! -e "$work/stub.log" ] && [ ! -e "$work/push.marker" ] && [ ! -e "$work/gh.log" ]
}
D="$W/hf"

# ---- H3: the happy path
world '1.2.3\n'; before_o=$(origin_refs); hotfix cve-fix "$D"
main_sha=$(git --git-dir="$O" rev-parse main)
t "AC45" "H3: a clean run exits 0" test "$(rc)" = 0
t "AC45" "H3: it prints the worktree DIR and the new version, one on each line, and nothing else" test "$(cat "$work/o")" = "$D
1.2.4"
t "AC45" "H3: DIR is a worktree of the clone on the new branch hotfix/cve-fix" \
  bash -c "git -C '$C' worktree list --porcelain | grep -qxF 'worktree $D' && test \"\$(git -C '$D' symbolic-ref HEAD)\" = refs/heads/hotfix/cve-fix"
t "AC45" "H3: the branch is origin/main as the remote has it NOW (the clone's origin/main was stale: it was fetched), and no commit was made" \
  bash -c "test \"\$(git -C '$C' rev-parse hotfix/cve-fix)\" = '$main_sha' && test \"\$(git -C '$D' rev-parse HEAD)\" = '$main_sha' && test \"\$(git -C '$C' rev-parse origin/main)\" = '$main_sha'"
t "AC45" "H3: it is not made from the caller's HEAD or from develop (neither file is there)" \
  bash -c "test ! -e '$D/caller-only' && test ! -e '$D/develop-only' && test \"\$(git -C '$C' rev-parse HEAD)\" != '$main_sha'"
t "AC45" "H3: DIR/VERSION holds the next patch version and a newline" test "$(cat "$D/VERSION"; echo x)" = "1.2.4
x"
t "AC45" "H3: refresh.sh ran once on DIR (--repo-dir DIR), after VERSION was written, without --go-root" \
  bash -c "test \"\$(grep -c '^args:' '$work/stub.log')\" = 1 && grep -q '^args:.*--repo-dir $D' '$work/stub.log' \
    && ! grep -q -- '--go-root' '$work/stub.log' && grep -qx 'version: 1.2.4' '$work/stub.log'"
t "AC45" "H3: refresh.sh ran in a repository root (the clone or DIR)" bash -c "grep -qxE 'cwd: ($C|$D)' '$work/stub.log'"
t "AC45" "H3: the changes are left uncommitted in DIR (VERSION modified, the refresh's file untracked)" \
  bash -c "git -C '$D' status --porcelain | grep -q '^ M VERSION\$' && git -C '$D' status --porcelain | grep -q 'build'"
t "AC45" "H3: the caller's clone is untouched (still on develop, clean)" \
  bash -c "test \"\$(git -C '$C' symbolic-ref --short HEAD)\" = develop && test -z \"\$(git -C '$C' status --porcelain)\""
t "AC45" "H3/H5: nothing was pushed (the origin's refs are unchanged, its push hook never ran) and gh was never called" \
  bash -c "test \"\$(git --git-dir='$O' for-each-ref | sha256sum)\" = '$before_o' && test ! -e '$work/push.marker' && test ! -e '$work/gh.log'"
t "AC45" "H5: the token in the environment appears nowhere the script wrote (output, error, DIR)" bash -c "! grep -rq $SENTINEL '$work/o' '$work/e' '$work/stub.log' '$D'"
# a second run with the same name is a clean refusal, not a mess (DIR exists now)
hotfix cve-fix "$D"
t "AC45" "H1: DIR that exists (the worktree of the run above) is refused: exit 2, nothing changed in it" bash -c "test \"\$(cat '$work/rc')\" = 2 && test \"\$(cat '$D/VERSION')\" = 1.2.4"

# ---- H3: a single-branch clone of develop has no origin/main at all: the branch and VERSION come from the main commit the script just fetched
world '1.2.3\n'; rm -rf "$C"
git clone -q --single-branch --branch develop "$O" "$C" 2>/dev/null && ( cd "$C" && echo c >caller-only && git add -A && git commit -q -m local )
t "AC45" "H3: the single-branch clone really has no origin/main" test -z "$(git -C "$C" for-each-ref refs/remotes/origin/main)"
before_o=$(origin_refs); hotfix cve-fix "$D"
main_sha=$(git --git-dir="$O" rev-parse main)
t "AC45" "H3: a single-branch clone of develop: exit 0, DIR and the new version printed" bash -c "test \"\$(cat '$work/rc')\" = 0 && test \"\$(cat '$work/o')\" = '$D
1.2.4'"
t "AC45" "H3: ...hotfix/cve-fix and DIR are at the main commit just fetched, and DIR/VERSION is that commit's next patch" \
  bash -c "test \"\$(git -C '$C' rev-parse hotfix/cve-fix)\" = '$main_sha' && test \"\$(git -C '$D' rev-parse HEAD)\" = '$main_sha' && test \"\$(cat '$D/VERSION')\" = 1.2.4 && test ! -e '$D/develop-only' && test ! -e '$D/caller-only'"
t "AC45" "H3: ...refresh.sh saw VERSION 1.2.4 and nothing was pushed" bash -c "grep -qx 'version: 1.2.4' '$work/stub.log' && test \"\$(git --git-dir='$O' for-each-ref | sha256sum)\" = '$before_o' && test ! -e '$work/push.marker'"

# ---- H3: the version arithmetic has no carry between the parts
for v in "0.4.9|0.4.10" "1.9.99|1.9.100" "10.0.0|10.0.1" "0.0.0|0.0.1"; do
  world "${v%%|*}\\n"; hotfix patch-1 "$D"
  t "AC45" "H3: VERSION ${v%%|*} on main gives ${v##*|}" \
    bash -c "test \"\$(cat '$work/rc')\" = 0 && test \"\$(cat '$D/VERSION')\" = '${v##*|}' \
      && test \"\$(tail -n 1 '$work/o')\" = '${v##*|}'"
done
world '1.2.3\n'; hotfix 2026-cve-1 "$D"
t "AC45" "H1: a name that starts with a digit and holds digits and hyphens is accepted" test "$(rc)" = 0

# ---- H1: the name
# one world for all names: every case must be refused on the same untouched clone
world '1.2.3\n'; lb=$(local_refs); ob=$(origin_refs)
for n in "Bad" "UPPER" "-x" "a_b" "a/b" "a b" "a.b" "x*" "../x" ""; do
  hotfix "$n" "$D"
  t "AC45" "H1: the name '$n' is refused: exit 2, nothing is made" \
    bash -c "test \"\$(cat '$work/rc')\" = 2 && $(declare -f nothing_made); C='$C'; work='$work'; nothing_made '$D'"
done
t "AC45" "H1: after all the refused names the clone and the origin are untouched (same refs, on develop, clean)" \
  bash -c "test \"\$(git -C '$C' for-each-ref refs/heads refs/tags | sha256sum)\" = '$lb' \
    && test \"\$(git --git-dir='$O' for-each-ref | sha256sum)\" = '$ob' \
    && test \"\$(git -C '$C' symbolic-ref --short HEAD)\" = develop && test -z \"\$(git -C '$C' status --porcelain)\""

# ---- H1: DIR must not exist
world '1.2.3\n'; mkdir "$D"; printf keep >"$D/file"; hotfix cve-fix "$D"
t "AC45" "H1: an existing directory is refused: exit 2, its content is untouched, no branch, no stub call" \
  bash -c "test \"\$(cat '$work/rc')\" = 2 && test \"\$(cat '$D/file')\" = keep && test \"\$(ls '$D' | wc -l)\" = 1 && test -z \"\$(git -C '$C' branch --list 'hotfix/*')\" && test ! -e '$work/stub.log'"
world '1.2.3\n'; mkdir "$D"; hotfix cve-fix "$D"
t "AC45" "H1: an existing EMPTY directory is refused too: exit 2, no branch" bash -c "test \"\$(cat '$work/rc')\" = 2 && test -z \"\$(git -C '$C' branch --list 'hotfix/*')\""
world '1.2.3\n'; printf keep >"$D"; hotfix cve-fix "$D"
t "AC45" "H1: an existing file at DIR is refused: exit 2, the file is untouched, no branch" bash -c "test \"\$(cat '$work/rc')\" = 2 && test \"\$(cat '$D')\" = keep && test -z \"\$(git -C '$C' branch --list 'hotfix/*')\""

# ---- H2: main's VERSION must be exactly one line x.y.z
while IFS='|' read -r lab txt; do
  world "$txt"; hotfix cve-fix "$D"
  t "AC45" "H2: main's VERSION $lab is refused: exit 2, the message names VERSION, nothing is made" \
    bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -q VERSION '$work/e' && $(declare -f nothing_made); C='$C'; work='$work'; nothing_made '$D'"
done <<'DATA'
that is empty|
that is only a line end|\n
with two parts|1.2\n
with four parts|1.2.3.4\n
with a suffix|1.2.3-rc1\n
with a v in front|v1.2.3\n
with a leading zero in the major|01.2.3\n
with a leading zero in the minor|1.02.3\n
with a leading zero in the patch|1.2.03\n
with two lines|1.2.3\n1.2.4\n
with a blank line after the version|1.2.3\n\n
with a space after the version|1.2.3 \n
with letters|a.b.c\n
with a minus sign|-1.2.3\n
with a carriage return|1.2.3\r\n
with a sign on the patch|1.2.+3\n
with a trailing dot|1.2.3.\n
DATA
world -; hotfix cve-fix "$D"
t "AC45" "H2: a main without a VERSION file is refused: exit 2, the message names VERSION, nothing is made" \
  bash -c "test \"\$(cat '$work/rc')\" = 2 && grep -q VERSION '$work/e' && $(declare -f nothing_made); C='$C'; work='$work'; nothing_made '$D'"

# ---- H4: a refresh.sh that fails fails the script with the same code and leaves nothing behind
for code in 1 2 3; do
  world '1.2.3\n'; lb=$(local_refs); hotfix cve-fix "$D" STUB_RC=$code
  t "AC45" "H4: refresh.sh exit $code fails create-hotfix.sh with exit $code" test "$(rc)" = "$code"
  t "AC45" "H4: ...and removes the worktree and the branch it made (no DIR, no hotfix branch, one worktree, the same local refs)" \
    bash -c "test ! -e '$D' && test -z \"\$(git -C '$C' branch --list 'hotfix/*')\" && test \"\$(git -C '$C' worktree list | wc -l)\" = 1 && test \"\$(git -C '$C' for-each-ref refs/heads refs/tags | sha256sum)\" = '$lb'"
  t "AC45" "H4: ...pushed nothing and called no gh" bash -c "test ! -e '$work/push.marker' && test ! -e '$work/gh.log'"
  hotfix cve-fix "$D"
  t "AC45" "H4: ...so the same name and DIR work again at once (exit 0)" test "$(rc)" = 0
done

# ---- H5: no token, no remote write: the script holds no git push, no gh call and no token name
t "AC45" "H5: create-hotfix.sh has no git push, no gh, no curl and reads no token or credential helper (comments aside)" python3 - "$root/$SCRIPT" <<'P'
import re, sys
code = [l for l in open(sys.argv[1]).read().split("\n") if not l.lstrip().startswith("#")]
bad = []
for n, l in enumerate(code, 1):
    if "git push" in l or "push " in l and "git" in l: bad.append("%d push: %s" % (n, l.strip()[:80]))
    # a gh, curl or wget as a command: matches "x && gh pr list" and "$(curl -s u)", refuses "echo ghost"
    gh_cmd = r"(?:^|[;&|(]|\$\(|\bthen |\bdo |\belse |\|\| |&& |! )\s*(?:gh|curl|wget)\s"
    if re.search(gh_cmd, l) or "/usr/bin/gh" in l: bad.append("%d tool: %s" % (n, l.strip()[:80]))
    for w in ("GH_TOKEN", "GITHUB_TOKEN", "x-access-token", "ASKPASS", "credential", "AUDITOR_APP"):
        if w in l: bad.append("%d token: %s" % (n, l.strip()[:80]))
assert not bad, bad
P
echo "create-hotfix: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
