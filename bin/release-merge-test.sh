#!/usr/bin/env bash
# proves: REQ-REL-017-AC13, REQ-REL-017-AC14
# bin/release-merge.sh TARGET SOURCE_COMMIT incoming|keep MESSAGE: after a release, the tagged commit goes into main and main into develop, each as one merge commit
# (the target's tip first parent, the source second), pushed without force. A VERSION that both sides changed is taken from the source (`incoming`) or the target
# (`keep`); any other conflict, or a refused push, exits 1 with nothing pushed. Every case runs on real throwaway repositories (a bare origin and a clone); the race
# of a target that moves while the script runs is made by a `git` shim first on PATH that advances origin's branch after each fetch. Needs git.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/release-merge.sh"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
real_git=$(command -v git)
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=seed GIT_AUTHOR_EMAIL=seed@example.invalid GIT_COMMITTER_NAME=seed GIT_COMMITTER_EMAIL=seed@example.invalid
pass=0 failn=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }

# the git shim: after a successful `fetch`, and only when RACE_BRANCH is set, a new commit lands on origin's RACE_BRANCH (the target moved under the script)
mkdir "$work/shim"
cat > "$work/shim/git" <<EOF
#!/usr/bin/env bash
"$real_git" "\$@" || exit \$?
if [ -n "\${RACE_BRANCH:-}" ]; then
  for a in "\$@"; do
    if [ "\$a" = fetch ]; then
      tree=\$("$real_git" --git-dir="\$RACE_ORIGIN" rev-parse "refs/heads/\$RACE_BRANCH^{tree}")
      c=\$(GIT_AUTHOR_NAME=racer GIT_COMMITTER_NAME=racer "$real_git" --git-dir="\$RACE_ORIGIN" commit-tree "\$tree" -p "refs/heads/\$RACE_BRANCH" -m "raced \$RANDOM")
      "$real_git" --git-dir="\$RACE_ORIGIN" update-ref "refs/heads/\$RACE_BRANCH" "\$c"
      echo "\$c" >> "\$RACE_LOG"
      break
    fi
  done
fi
EOF
chmod +x "$work/shim/git"

# repos NAME: origin.git and a clone with
#   base B (VERSION 1.0.0, conf.txt)    main: M1 (VERSION 1.1.0, m.txt)    develop: D1 (VERSION 1.3.0, d.txt)
#   release/v1.2: R1 (VERSION 1.2.0, r.txt) = the TAGGED commit, then R2 (later.txt), a later commit the tag does not cover
# The clone is at R1 (detached), as the release workflow's checkout of the tag is, and has no local develop.
repos() {
  R="$work/$1"; mkdir -p "$R"
  O="$R/origin.git"; "$real_git" init -q --bare -b main "$O"
  "$real_git" init -q -b main "$R/seed"; G=("$real_git" -C "$R/seed")
  echo 1.0.0 > "$R/seed/VERSION"; echo base > "$R/seed/conf.txt"; echo a > "$R/seed/a.txt"
  "${G[@]}" add -A; "${G[@]}" commit -q -m base; B=$("${G[@]}" rev-parse HEAD)
  "${G[@]}" remote add origin "$O"
  echo 1.1.0 > "$R/seed/VERSION"; echo m > "$R/seed/m.txt"; "${G[@]}" add -A; "${G[@]}" commit -q -m "main moves"
  "${G[@]}" checkout -q -b develop "$B"
  echo 1.3.0 > "$R/seed/VERSION"; echo d > "$R/seed/d.txt"; "${G[@]}" add -A; "${G[@]}" commit -q -m "develop moves"
  "${G[@]}" checkout -q -b release/v1.2 "$B"
  echo 1.2.0 > "$R/seed/VERSION"; echo r > "$R/seed/r.txt"; "${G[@]}" add -A; "${G[@]}" commit -q -m "release 1.2.0"; R1=$("${G[@]}" rev-parse HEAD)
  echo later > "$R/seed/later.txt"; "${G[@]}" add -A; "${G[@]}" commit -q -m "a later commit on the release branch"; R2=$("${G[@]}" rev-parse HEAD)
  "${G[@]}" push -q origin main develop release/v1.2
  "$real_git" clone -q "$O" "$R/clone"; "$real_git" -C "$R/clone" checkout -q --detach "$R1"
}
og() { "$real_git" --git-dir="$O" "$@"; }                       # ask the origin
file_at() { og show "$1:$2" | tr -d '\n'; }                       # file_at REV PATH
refs_of_origin() { og for-each-ref --format='%(refname) %(objectname)'; }
# run_merge ARGS...: the script in the clone, with an identity in the environment (author and committer differ so a mix-up shows)
run_merge() {
  rc=0
  ( cd "$R/clone" && GIT_AUTHOR_NAME="Release Author" GIT_AUTHOR_EMAIL=author@example.invalid GIT_COMMITTER_NAME="Release Committer" GIT_COMMITTER_EMAIL=committer@example.invalid \
      bash "$script" "$@" ) > "$R/out" 2> "$R/err" || rc=$?
}
check() { # check NAME condition-command...
  local name=$1; shift
  if "$@"; then ok "$name"; else bad "$name"; fi
}

# ---- AC13: main with incoming, then develop with keep ----
repos flow
main_before=$(og rev-parse main); dev_before=$(og rev-parse develop)
run_merge main "$R1" incoming "Merge v1.2.0 into main"
check "AC13 merging the tagged commit into main exits 0" test "$rc" = 0
main_after=$(og rev-parse main)
check "AC13 main gains exactly one merge commit, the old main tip first and the tagged commit second" \
  test "$(og rev-list --count --first-parent "$main_before..$main_after")" = 1 -a "$(og rev-parse "$main_after^1")" = "$main_before" -a "$(og rev-parse "$main_after^2")" = "$R1" -a "$(og rev-list --parents -n1 "$main_after" | wc -w)" = 3
check "AC13 main ends with the release's VERSION (incoming), though main had changed it too" test "$(file_at main VERSION)" = 1.2.0
check "AC13 the files of both sides are in main (m.txt from main, r.txt from the release)" test "$(file_at main m.txt)" = m -a "$(file_at main r.txt)" = r
check "AC13 the commit after the tag is not merged: the tagged commit, never the branch tip" test -z "$(og rev-list "$main_after" | grep -x "$R2" || true)"
check "AC13 the merge commit's message is the MESSAGE given" test "$(og log -1 --format=%B "$main_after" | sed -e :a -e '/^\n*$/{$d;N;ba' -e '}')" = "Merge v1.2.0 into main"
check "AC13 author and committer come from the environment" test "$(og log -1 --format='%an <%ae>|%cn <%ce>' "$main_after")" = "Release Author <author@example.invalid>|Release Committer <committer@example.invalid>"
check "AC13 develop was not touched by the first call" test "$(og rev-parse develop)" = "$dev_before"

"$real_git" -C "$R/clone" fetch -q origin
run_merge develop "$main_after" keep "Merge main into develop"
check "AC13 merging main into develop exits 0" test "$rc" = 0
dev_after=$(og rev-parse develop)
check "AC13 develop gains exactly one merge commit, the old develop tip first and main's tip second" \
  test "$(og rev-list --count --first-parent "$dev_before..$dev_after")" = 1 -a "$(og rev-list --parents -n1 "$dev_after" | wc -w)" = 3 -a "$(og rev-parse "$dev_after^1")" = "$dev_before" -a "$(og rev-parse "$dev_after^2")" = "$main_after"
check "AC13 develop keeps its own VERSION (keep), though main's differs" test "$(file_at develop VERSION)" = 1.3.0
check "AC13 develop holds the release's files and its own" test "$(file_at develop r.txt)" = r -a "$(file_at develop d.txt)" = d -a "$(file_at develop m.txt)" = m
check "AC13 main is not changed by the second call" test "$(og rev-parse main)" = "$main_after"
check "AC13 both pushes were plain: the old tips stay ancestors of the new ones" test "$(og merge-base --is-ancestor "$main_before" main && og merge-base --is-ancestor "$dev_before" develop && echo y)" = y

# the same call again changes nothing and exits 0, saying why
refs_before=$(refs_of_origin)
run_merge main "$R1" incoming "Merge v1.2.0 into main"
check "AC13 a source the target already holds: exit 0" test "$rc" = 0
check "AC13 ... it says 'release-merge: main already holds <commit>'" grep -qxF "release-merge: main already holds $R1" "$R/out" "$R/err"
check "AC13 ... and changes nothing on origin" test "$(refs_of_origin)" = "$refs_before"
run_merge develop "$main_after" keep "Merge main into develop"
check "AC13 develop already holds main's tip: exit 0, nothing changed" test "$rc" = 0 -a "$(refs_of_origin)" = "$refs_before"

# a source that is the target's own tip is already held too
repos tip-held
refs_before=$(refs_of_origin)
run_merge main "$(og rev-parse main)" incoming "no merge"
check "AC13 a source equal to the target's tip: exit 0, nothing changed" test "$rc" = 0 -a "$(refs_of_origin)" = "$refs_before"

# a target that is strictly behind its source still gets a merge commit (the release is always merged as a merge commit, never fast-forwarded)
repos behind
og update-ref refs/heads/main "$B"; main_before=$B
run_merge main "$R1" incoming "Merge v1.2.0 into main"
check "AC13 a target behind its source: still one merge commit, parents the old tip then the source" \
  test "$rc" = 0 -a "$(og rev-parse main^1)" = "$B" -a "$(og rev-parse main^2)" = "$R1"

# the clone need not have a local TARGET branch, nor be on any branch
repos no-local-branch
"$real_git" -C "$R/clone" branch -D main > /dev/null 2>&1 || true
run_merge develop "$(og rev-parse main)" keep "Merge main into develop"
check "AC13 works from a detached clone with no local develop or main branch" test "$rc" = 0 -a "$(og rev-parse develop^2)" = "$(og rev-parse main)"

# ---- AC14: conflicts and refused pushes ----
conflict_case() { # conflict_case NAME: both sides edit conf.txt (and, with VERSION, both edit VERSION too); the script must exit 1 and push nothing
  local name=$1 mode=$2
  repos "$name"
  "${G[@]}" checkout -q main; echo "main's edit" > "$R/seed/conf.txt"; "${G[@]}" commit -q -am "main edits conf.txt"; "${G[@]}" push -q origin main
  "${G[@]}" checkout -q release/v1.2; echo "release's edit" > "$R/seed/conf.txt"; "${G[@]}" commit -q -am "release edits conf.txt"; tagged=$("${G[@]}" rev-parse HEAD); "${G[@]}" push -q origin release/v1.2
  "$real_git" -C "$R/clone" fetch -q origin
  refs_before=$(refs_of_origin)
  run_merge main "$tagged" "$mode" "Merge into main"
  check "AC14 a conflict in conf.txt ($mode, VERSION conflicts too and is resolved by the rule): exit 1" test "$rc" = 1
  check "AC14 ... nothing is pushed: every ref of origin is as before" test "$(refs_of_origin)" = "$refs_before"
}
conflict_case conflict-incoming incoming
conflict_case conflict-keep keep

repos conflict-only-other   # VERSION is not touched by either side, only conf.txt conflicts
"${G[@]}" checkout -q main; echo "main's edit" > "$R/seed/conf.txt"; "${G[@]}" commit -q -am "main edits conf.txt"; "${G[@]}" push -q origin main
"${G[@]}" checkout -q -b release/v1.5 "$B"; echo "release's edit" > "$R/seed/conf.txt"; "${G[@]}" commit -q -am "release edits conf.txt"; tagged=$("${G[@]}" rev-parse HEAD); "${G[@]}" push -q origin release/v1.5
"$real_git" -C "$R/clone" fetch -q origin; refs_before=$(refs_of_origin)
run_merge main "$tagged" incoming "Merge into main"
check "AC14 a conflict in a file other than VERSION alone: exit 1, nothing pushed" test "$rc" = 1 -a "$(refs_of_origin)" = "$refs_before"

# a push refused because the target moved while the script ran: no force, exit 1, the target is the racer's
race_case() { # race_case NAME TARGET SOURCE_VAR MODE
  repos "$1"
  export RACE_ORIGIN="$O" RACE_BRANCH="$2" RACE_LOG="$R/race.log"; : > "$RACE_LOG"
  src=${!3}
  PATH="$work/shim:$PATH" run_merge "$2" "$src" "$4" "Merge into $2"
  unset RACE_BRANCH
  check "AC14 the $2 moved after the script's fetch: exit 1 (a non-fast-forward push is refused, never forced)" test "$rc" = 1
  check "AC14 ... the target is left as the racer made it (its last commit is still the tip)" test "$(og rev-parse "$2")" = "$(tail -1 "$RACE_LOG")"
  check "AC14 ... and the script's own merge commit is not on origin" test "$(og log "$2" --format=%an | grep -cx 'Release Author' || true)" = 0
}
race_case race-main main R1 incoming
race_case race-develop develop R1 keep

repos hook-refuses
printf '#!/bin/sh\necho "remote: protected branch" >&2\nexit 1\n' > "$O/hooks/pre-receive"; chmod +x "$O/hooks/pre-receive"
refs_before=$(refs_of_origin)
run_merge main "$R1" incoming "Merge into main"
check "AC14 origin refuses the push (a hook): exit 1, nothing changed" test "$rc" = 1 -a "$(refs_of_origin)" = "$refs_before"

repos bad-mode
refs_before=$(refs_of_origin)
run_merge main "$R1" sideways "Merge into main"
check "a mode other than incoming or keep is refused (non-zero) and nothing is pushed" test "$rc" != 0 -a "$(refs_of_origin)" = "$refs_before"

echo "release-merge: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
