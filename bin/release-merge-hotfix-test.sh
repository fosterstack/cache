#!/usr/bin/env bash
# proves: REQ-REL-018-AC9
# bin/release-merge-hotfix.sh COMMIT: after a hotfix release, the tagged commit goes into main (bin/release-merge.sh, mode incoming), then the tip of origin/main goes into develop and into each
# origin/release/* branch whose tip main does not hold (mode keep), every one a merge commit pushed without force. Exit 0 when all are done or already hold it; exit 1 at the first that fails,
# leaving the earlier ones done and merging nothing after it. Every case runs on real throwaway repositories (a bare origin and a clone). The release branches are taken in name order (the order
# `git for-each-ref` gives), which is the order the conflict cases below rely on. Run in a clone that has bin/release-merge.sh next to the script, as the workflow's checkout does. Needs git.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=seed GIT_AUTHOR_EMAIL=seed@example.invalid GIT_COMMITTER_NAME=seed GIT_COMMITTER_EMAIL=seed@example.invalid
pass=0 failn=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
ck() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }      # ck NAME EXPRESSION: the expression is evaluated here, so it may call the helpers below
[ -f "$here/release-merge-hotfix.sh" ] || { bad "bin/release-merge-hotfix.sh does not exist (the merge job's hotfix path): none of the cases below can run"; echo "release-merge-hotfix: $pass passed, $failn failed"; exit 1; }
[ -f "$here/release-merge.sh" ] || { bad "bin/release-merge.sh does not exist"; echo "release-merge-hotfix: $pass passed, $failn failed"; exit 1; }

# repos NAME [OPEN [HELD]]: origin.git and a clone (detached at the hotfix commit H, as the tag push's checkout is). OPEN is the space-separated list of open release branches, each with its own
# VERSION (x.y.0) and file; HELD is the list of release branches whose tip main already holds (at base B, which main holds). Default: one open release, v1.2, and one held, v1.0.
#   base B (VERSION 1.0.0, conf.txt)   main: M1 (VERSION 1.1.0, m.txt)   hotfix/fix: H (VERSION 1.1.1, h.txt) on M1   develop: D1 (VERSION 1.3.0, d.txt) on B
#   release/vX.Y for each open one: RX (VERSION X.Y.0, rX.Y.txt) on B
repos() {
  R="$work/$1"; mkdir -p "$R"
  local open=${2-v1.2} held=${3-v1.0}
  O="$R/origin.git"; git init -q --bare -b main "$O"
  git init -q -b main "$R/seed"; G=(git -C "$R/seed")
  echo 1.0.0 > "$R/seed/VERSION"; echo base > "$R/seed/conf.txt"
  "${G[@]}" add -A; "${G[@]}" commit -q -m base; B=$("${G[@]}" rev-parse HEAD)
  "${G[@]}" remote add origin "$O"
  echo 1.1.0 > "$R/seed/VERSION"; echo m > "$R/seed/m.txt"; "${G[@]}" add -A; "${G[@]}" commit -q -m "main moves"; M1=$("${G[@]}" rev-parse HEAD)
  "${G[@]}" checkout -q -b hotfix/fix
  echo 1.1.1 > "$R/seed/VERSION"; echo h > "$R/seed/h.txt"; "${G[@]}" add -A; "${G[@]}" commit -q -m "the hotfix"; H=$("${G[@]}" rev-parse HEAD)
  "${G[@]}" checkout -q -b develop "$B"
  echo 1.3.0 > "$R/seed/VERSION"; echo d > "$R/seed/d.txt"; "${G[@]}" add -A; "${G[@]}" commit -q -m "develop moves"; D1=$("${G[@]}" rev-parse HEAD)
  local r
  for r in $open; do
    "${G[@]}" checkout -q -b "release/$r" "$B"
    echo "${r#v}.0" > "$R/seed/VERSION"; echo "$r" > "$R/seed/r$r.txt"; "${G[@]}" add -A; "${G[@]}" commit -q -m "release $r"
  done
  for r in $held; do "${G[@]}" branch "release/$r" "$B"; done
  "${G[@]}" push -q origin --all
  git clone -q "$O" "$R/clone"; git -C "$R/clone" checkout -q --detach "$H"
  mkdir -p "$R/clone/bin"; cp "$here/release-merge.sh" "$here/release-merge-hotfix.sh" "$R/clone/bin/"
}
og() { git --git-dir="$O" "$@"; }
file_at() { og show "$1:$2" | tr -d '\n'; }
refs_of_origin() { og for-each-ref --format='%(refname) %(objectname)'; }
# run_hotfix_merge COMMIT: the script in the clone, with an identity in the environment
run_hotfix_merge() {
  rc=0
  ( cd "$R/clone" && GIT_AUTHOR_NAME="Release Author" GIT_AUTHOR_EMAIL=author@example.invalid GIT_COMMITTER_NAME="Release Committer" GIT_COMMITTER_EMAIL=committer@example.invalid \
      bash bin/release-merge-hotfix.sh "$1" ) > "$R/out" 2> "$R/err" || rc=$?
}
# merged_into BRANCH BEFORE SECOND: BRANCH gained exactly one merge commit, the old tip first parent and SECOND the second, and only that
merged_into() {
  local b=$1 before=$2 second=$3 after
  after=$(og rev-parse "refs/heads/$b")
  [ "$(og rev-list --count --first-parent "$before..$after")" = 1 ] && [ "$(og rev-list --parents -n1 "$after" | wc -w)" = 3 ] \
    && [ "$(og rev-parse "$after^1")" = "$before" ] && [ "$(og rev-parse "$after^2")" = "$second" ] && og merge-base --is-ancestor "$before" "$after"
}
unchanged() { [ "$(og rev-parse "refs/heads/$1")" = "$2" ]; }

# ---- AC9: one open release branch, one held ----
repos flow
main_before=$(og rev-parse main); dev_before=$(og rev-parse develop); rel_before=$(og rev-parse release/v1.2); held_before=$(og rev-parse release/v1.0); hot_before=$(og rev-parse hotfix/fix)
run_hotfix_merge "$H"
check "AC9 exit 0 when every merge is done" test "$rc" = 0
check "AC9 main gains one merge commit: its old tip first, the hotfix commit second" merged_into main "$main_before" "$H"
check "AC9 main ends with the hotfix's VERSION (1.1.1) and holds the hotfix's file" test "$(file_at main VERSION)" = 1.1.1 -a "$(file_at main h.txt)" = h
main_after=$(og rev-parse main)
check "AC9 develop gains one merge commit: its old tip first, main's new tip (not the hotfix commit) second" merged_into develop "$dev_before" "$main_after"
check "AC9 develop keeps its own VERSION (1.3.0) and holds the hotfix's and main's files" test "$(file_at develop VERSION)" = 1.3.0 -a "$(file_at develop h.txt)" = h -a "$(file_at develop m.txt)" = m -a "$(file_at develop d.txt)" = d
check "AC9 the open release branch gains one merge commit: its old tip first, main's new tip second" merged_into release/v1.2 "$rel_before" "$main_after"
check "AC9 the open release branch keeps its own VERSION (1.2.0) and holds the hotfix's file" test "$(file_at release/v1.2 VERSION)" = 1.2.0 -a "$(file_at release/v1.2 h.txt)" = h -a "$(file_at release/v1.2 rv1.2.txt)" = v1.2
check "AC9 a release branch main already holds (release/v1.0) is left alone" unchanged release/v1.0 "$held_before"
check "AC9 the hotfix branch itself is not touched" unchanged hotfix/fix "$hot_before"
check "AC9 author and committer of the merge commits come from the environment" test "$(og log -1 --format='%an <%ae>|%cn <%ce>' main)" = "Release Author <author@example.invalid>|Release Committer <committer@example.invalid>"
# a run started again changes nothing
refs_before=$(refs_of_origin)
run_hotfix_merge "$H"
check "AC9 a second run exits 0" test "$rc" = 0
check "AC9 a second run changes nothing on origin" test "$(refs_of_origin)" = "$refs_before"
run_hotfix_merge "$H"
check "AC9 a third run changes nothing either" test "$rc" = 0 -a "$(refs_of_origin)" = "$refs_before"

# ---- zero release branches ----
repos none "" ""
main_before=$(og rev-parse main); dev_before=$(og rev-parse develop)
run_hotfix_merge "$H"
check "AC9 no release branch: exit 0" test "$rc" = 0
ck "AC9 no release branch: main and develop are merged" 'merged_into main "$main_before" "$H" && [ "$(file_at develop VERSION)" = 1.3.0 ]'
check "AC9 no release branch: develop got main's new tip" merged_into develop "$dev_before" "$(og rev-parse main)"
check "AC9 no release branch: no release branch appears" test -z "$(og for-each-ref --format='%(refname)' 'refs/heads/release/*')"

# ---- one release branch, and it is held by main ----
repos only-held "" "v1.0"
rel_before=$(og rev-parse release/v1.0)
run_hotfix_merge "$H"
check "AC9 only a held release branch: exit 0, main and develop merged, the release branch untouched" test "$rc" = 0 -a "$(file_at main VERSION)" = 1.1.1 -a "$(file_at develop VERSION)" = 1.3.0 -a "$(og rev-parse release/v1.0)" = "$rel_before"
# a release branch at main's old tip is held too
repos held-at-tip "" ""
og branch release/v1.1 "$M1"; git -C "$R/clone" fetch -q origin
run_hotfix_merge "$H"
check "AC9 a release branch at main's old tip is held by main: left alone" test "$rc" = 0 -a "$(og rev-parse release/v1.1)" = "$M1"

# ---- two open release branches, one held ----
repos two-open "v1.2 v1.3" "v1.0"
main_before=$(og rev-parse main); r2_before=$(og rev-parse release/v1.2); r3_before=$(og rev-parse release/v1.3); held_before=$(og rev-parse release/v1.0)
run_hotfix_merge "$H"
main_after=$(og rev-parse main)
check "AC9 two open release branches: exit 0" test "$rc" = 0
ck "AC9 both open release branches get main's new tip as a merge commit, each with its own VERSION" 'merged_into release/v1.2 "$r2_before" "$main_after" && [ "$(file_at release/v1.2 VERSION)" = 1.2.0 ] && [ "$(file_at release/v1.3 VERSION)" = 1.3.0 ]'
check "AC9 ... the second one too" merged_into release/v1.3 "$r3_before" "$main_after"
check "AC9 ... and the held one is left alone" unchanged release/v1.0 "$held_before"

# ---- VERSION changed on both sides: the hotfix's wins in main, each other branch keeps its own ----
repos main-moved "v1.2"
"${G[@]}" checkout -q main; echo 1.1.5 > "$R/seed/VERSION"; echo later > "$R/seed/later.txt"; "${G[@]}" add -A; "${G[@]}" commit -q -m "main moved on and changed VERSION"; "${G[@]}" push -q origin main
git -C "$R/clone" fetch -q origin; main_before=$(og rev-parse main); dev_before=$(og rev-parse develop); rel_before=$(og rev-parse release/v1.2)
run_hotfix_merge "$H"
check "AC9 main moved on with another VERSION: exit 0" test "$rc" = 0
ck "AC9 ... main gets one merge commit and the hotfix's VERSION (1.1.1), not its own 1.1.5" 'merged_into main "$main_before" "$H" && [ "$(file_at main VERSION)" = 1.1.1 ] && [ "$(file_at main later.txt)" = later ]'
check "AC9 ... develop keeps 1.3.0 and the release branch keeps 1.2.0" test "$(file_at develop VERSION)" = 1.3.0 -a "$(file_at release/v1.2 VERSION)" = 1.2.0
ck "AC9 ... both got main's new tip" 'merged_into develop "$dev_before" "$(og rev-parse main)" && [ "$(og rev-parse release/v1.2^2)" = "$(og rev-parse main)" ]'

# ---- the hotfix commit is already in main (main holds it): nothing to do, exit 0 ----
repos already-held
og update-ref refs/heads/main "$H"
git -C "$R/clone" fetch -q origin
run_hotfix_merge "$H"
check "AC9 main already holds the hotfix commit: exit 0 and main is not merged again" test "$rc" = 0 -a "$(og rev-parse main)" = "$H"
check "AC9 ... but develop and the open release branch still get main's tip" test "$(og rev-parse develop^2)" = "$H" -a "$(og rev-parse release/v1.2^2)" = "$H"

# ---- conflicts: a file other than VERSION stops the run; what is done stays, nothing after it is merged ----
repos conflict-main
"${G[@]}" checkout -q main; echo "main's edit" > "$R/seed/conf.txt"; "${G[@]}" commit -q -am "main edits conf.txt"; "${G[@]}" push -q origin main
"${G[@]}" checkout -q -b hotfix/clash hotfix/fix; echo "hotfix's edit" > "$R/seed/conf.txt"; "${G[@]}" commit -q -am "the hotfix edits conf.txt"; HC=$("${G[@]}" rev-parse HEAD); "${G[@]}" push -q origin hotfix/clash
git -C "$R/clone" fetch -q origin
refs_before=$(refs_of_origin)
run_hotfix_merge "$HC"
check "AC9 a conflict in conf.txt when merging into main: exit 1" test "$rc" = 1
check "AC9 ... nothing is pushed: every ref of origin is as before" test "$(refs_of_origin)" = "$refs_before"

repos conflict-develop
"${G[@]}" checkout -q develop; echo "develop's edit" > "$R/seed/conf.txt"; "${G[@]}" commit -q -am "develop edits conf.txt"; "${G[@]}" push -q origin develop
"${G[@]}" checkout -q -b hotfix/clash hotfix/fix; echo "hotfix's edit" > "$R/seed/conf.txt"; "${G[@]}" commit -q -am "the hotfix edits conf.txt"; HC=$("${G[@]}" rev-parse HEAD); "${G[@]}" push -q origin hotfix/clash
git -C "$R/clone" fetch -q origin
main_before=$(og rev-parse main); dev_before=$(og rev-parse develop); rel_before=$(og rev-parse release/v1.2)
run_hotfix_merge "$HC"
check "AC9 a conflict in conf.txt when merging into develop: exit 1" test "$rc" = 1
check "AC9 ... main, merged before it, stays merged (the hotfix commit is its second parent)" merged_into main "$main_before" "$HC"
check "AC9 ... develop is unchanged" unchanged develop "$dev_before"
check "AC9 ... and the open release branch after it is not merged" unchanged release/v1.2 "$rel_before"
run_hotfix_merge "$HC"
check "AC9 started again with the conflict still there: exit 1 again, still nothing merged after it" test "$rc" = 1 -a "$(og rev-parse release/v1.2)" = "$rel_before" -a "$(og rev-parse develop)" = "$dev_before"

repos conflict-release "v1.2 v1.3"
"${G[@]}" checkout -q release/v1.2; echo "release's edit" > "$R/seed/conf.txt"; "${G[@]}" commit -q -am "release/v1.2 edits conf.txt"; "${G[@]}" push -q origin release/v1.2
"${G[@]}" checkout -q -b hotfix/clash hotfix/fix; echo "hotfix's edit" > "$R/seed/conf.txt"; "${G[@]}" commit -q -am "the hotfix edits conf.txt"; HC=$("${G[@]}" rev-parse HEAD); "${G[@]}" push -q origin hotfix/clash
git -C "$R/clone" fetch -q origin
main_before=$(og rev-parse main); dev_before=$(og rev-parse develop); r2_before=$(og rev-parse release/v1.2); r3_before=$(og rev-parse release/v1.3)
run_hotfix_merge "$HC"
check "AC9 a conflict in conf.txt when merging into release/v1.2: exit 1" test "$rc" = 1
ck "AC9 ... main and develop, merged before it, stay merged" 'merged_into main "$main_before" "$HC" && [ "$(og rev-parse develop^2)" = "$(og rev-parse main)" ]'
ck "AC9 ... release/v1.2 is unchanged and release/v1.3, after it, is not merged" 'unchanged release/v1.2 "$r2_before" && [ "$(og rev-parse release/v1.3)" = "$r3_before" ]'

# ---- a push refused by origin: exit 1, the earlier ones stay done ----
repos hook-refuses-develop
printf '#!/bin/sh\nwhile read old new ref; do [ "$ref" = refs/heads/develop ] && { echo "remote: protected branch" >&2; exit 1; }; done\nexit 0\n' > "$O/hooks/pre-receive"; chmod +x "$O/hooks/pre-receive"
main_before=$(og rev-parse main); dev_before=$(og rev-parse develop); rel_before=$(og rev-parse release/v1.2)
run_hotfix_merge "$H"
check "AC9 origin refuses the push to develop: exit 1" test "$rc" = 1
ck "AC9 ... main is merged, develop and the release branch after it are not" 'merged_into main "$main_before" "$H" && [ "$(og rev-parse develop)" = "$dev_before" ] && [ "$(og rev-parse release/v1.2)" = "$rel_before" ]'

echo "release-merge-hotfix: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
