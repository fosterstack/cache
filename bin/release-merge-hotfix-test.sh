#!/usr/bin/env bash
# proves: REQ-REL-018-AC9
# bin/release-merge-hotfix.sh COMMIT: after a hotfix release, the tagged commit goes into main (bin/release-merge.sh,
# mode incoming), then the tip of origin/main goes into develop and into each origin/release/* branch whose tip main
# does not hold (mode keep), every one a merge commit made by GitHub and moved without force. Exit 0 when all are done
# or already hold it; exit 1 at the first that fails, leaving the earlier ones done and merging nothing after it.
# Every case runs on a real bare origin and a clone, with a fake gh (bin/release-merge-fake-gh.sh) first on PATH. The
# release branches are taken in name order (the order `git for-each-ref` gives), which the conflict cases rely on.
# Run in a clone that has bin/release-merge.sh next to the script, as the workflow's checkout does. Needs git, gpg.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=seed GIT_AUTHOR_EMAIL=seed@example.invalid
export GIT_COMMITTER_NAME=seed GIT_COMMITTER_EMAIL=seed@example.invalid
trap 'for h in "$work"/gpg-*; do gpgconf --homedir "$h" --kill all 2> /dev/null || true; done; rm -rf "$work"' EXIT
pass=0 failn=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
for f in release-merge-hotfix.sh release-merge.sh release-merge-fake-gh.sh; do
  [ -f "$here/$f" ] && continue
  bad "bin/$f does not exist"; echo "release-merge-hotfix: $pass passed, $failn failed"; exit 1
done

# the key standing in for GitHub's web-flow key (gpg-webflow signs, gpg-verify trusts only its public half)
mkdir -m 700 "$work/gpg-webflow" "$work/gpg-verify"
GNUPGHOME="$work/gpg-webflow" gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
  --quick-generate-key "GitHub <noreply@github.com>" ed25519 sign never 2> /dev/null
GNUPGHOME="$work/gpg-webflow" gpg --armor --export > "$work/webflow.pub.asc"
GNUPGHOME="$work/gpg-verify" gpg --batch --quiet --import "$work/webflow.pub.asc" 2> /dev/null
export FAKE_GH_GNUPGHOME="$work/gpg-webflow"
FAKE_GH_KEY=$(GNUPGHOME="$work/gpg-webflow" gpg --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')
export FAKE_GH_KEY
mkdir "$work/fakebin"
cp "$here/release-merge-fake-gh.sh" "$work/fakebin/gh"; chmod +x "$work/fakebin/gh"

# repos NAME [OPEN [HELD]]: origin.git and a clone (detached at the hotfix commit H, as the tag push's checkout is).
# OPEN is the space-separated list of open release branches, each with its own VERSION (x.y.0) and file; HELD is the
# list of release branches whose tip main already holds (at base B). Default: open v1.2, held v1.0.
#   base B (VERSION 1.0.0, conf.txt)   main: M1 (VERSION 1.1.0, m.txt)   hotfix/fix: H (VERSION 1.1.1, h.txt) on M1
#   develop: D1 (VERSION 1.3.0, d.txt) on B     release/vX.Y for each open one: RX (VERSION X.Y.0, rX.Y.txt) on B
repos() {
  R="$work/$1"; mkdir -p "$R"
  local open=${2-v1.2} held=${3-v1.0}
  O="$R/origin.git"; git init -q --bare -b main "$O"
  git init -q -b main "$R/seed"; G=(git -C "$R/seed")
  echo 1.0.0 > "$R/seed/VERSION"; echo base > "$R/seed/conf.txt"
  "${G[@]}" add -A; "${G[@]}" commit -q -m base; B=$("${G[@]}" rev-parse HEAD)
  "${G[@]}" remote add origin "$O"
  echo 1.1.0 > "$R/seed/VERSION"; echo m > "$R/seed/m.txt"
  "${G[@]}" add -A; "${G[@]}" commit -q -m "main moves"; M1=$("${G[@]}" rev-parse HEAD)
  "${G[@]}" checkout -q -b hotfix/fix
  echo 1.1.1 > "$R/seed/VERSION"; echo h > "$R/seed/h.txt"
  "${G[@]}" add -A; "${G[@]}" commit -q -m "the hotfix"; H=$("${G[@]}" rev-parse HEAD)
  "${G[@]}" checkout -q -b develop "$B"
  echo 1.3.0 > "$R/seed/VERSION"; echo d > "$R/seed/d.txt"
  "${G[@]}" add -A; "${G[@]}" commit -q -m "develop moves"
  local r
  for r in $open; do
    "${G[@]}" checkout -q -b "release/$r" "$B"
    echo "${r#v}.0" > "$R/seed/VERSION"; echo "$r" > "$R/seed/r$r.txt"
    "${G[@]}" add -A; "${G[@]}" commit -q -m "release $r"
  done
  for r in $held; do "${G[@]}" branch "release/$r" "$B"; done
  "${G[@]}" push -q origin --all
  git clone -q "$O" "$R/clone"; git -C "$R/clone" checkout -q --detach "$H"
  mkdir -p "$R/clone/bin"; cp "$here/release-merge.sh" "$here/release-merge-hotfix.sh" "$R/clone/bin/"
  export FAKE_GH_ORIGIN="$O" FAKE_GH_LOG="$R/gh.log"; : > "$FAKE_GH_LOG"
}
og() { git --git-dir="$O" "$@"; }
file_at() { og show "$1:$2" | tr -d '\n'; }
refs_of_origin() { og for-each-ref --format='%(refname) %(objectname)'; }
# run_hotfix_merge COMMIT: the script in the clone, gh from the fake, an identity in the environment
run_hotfix_merge() {
  rc=0
  ( cd "$R/clone" && PATH="$work/fakebin:$PATH" GH_TOKEN=test-token-not-real GITHUB_REPOSITORY=fosterstack/cache \
      GIT_AUTHOR_NAME="Release Author" GIT_AUTHOR_EMAIL=author@example.invalid \
      GIT_COMMITTER_NAME="Release Committer" GIT_COMMITTER_EMAIL=committer@example.invalid \
      bash bin/release-merge-hotfix.sh "$1" ) > "$R/out" 2> "$R/err" || rc=$?
}
# merged_into BRANCH BEFORE SECOND: BRANCH gained exactly one merge commit, old tip first parent, SECOND the second
merged_into() {
  local b=$1 before=$2 second=$3 after
  after=$(og rev-parse "refs/heads/$b")
  [ "$(og rev-list --count --first-parent "$before..$after")" = 1 ] || return 1
  [ "$(og rev-list --parents -n1 "$after" | wc -w)" = 3 ] || return 1
  [ "$(og rev-parse "$after^1")" = "$before" ] && [ "$(og rev-parse "$after^2")" = "$second" ] \
    && og merge-base --is-ancestor "$before" "$after"
}
unchanged() { [ "$(og rev-parse "refs/heads/$1")" = "$2" ]; }
is() { [ "$1" = "$2" ]; }
has() { [ "$(file_at "$1" "$2")" = "$3" ]; }                      # has REV PATH CONTENT
by_github() {
  [ "$(og log -1 --format='%an <%ae>|%cn <%ce>' "$1")" = "GitHub <noreply@github.com>|GitHub <noreply@github.com>" ]
}
web_flow_signed() { GNUPGHOME="$work/gpg-verify" git --git-dir="$O" verify-commit "$1" > /dev/null 2>&1; }
no_tmp_branch() { [ -z "$(og for-each-ref 'refs/heads/release-merge-tmp/*')" ]; }
merged_by_github() { by_github "$1" && web_flow_signed "$1"; }
# push_clash HOTFIX_NAME [BRANCH]: BRANCH (default main) and a new hotfix branch both edit conf.txt; sets HC
push_clash() {
  "${G[@]}" checkout -q "${2:-main}"; echo "its edit" > "$R/seed/conf.txt"
  "${G[@]}" commit -q -am "edits conf.txt"; "${G[@]}" push -q origin "${2:-main}"
  "${G[@]}" checkout -q -b "hotfix/$1" hotfix/fix; echo "hotfix's edit" > "$R/seed/conf.txt"
  "${G[@]}" commit -q -am "the hotfix edits conf.txt"; HC=$("${G[@]}" rev-parse HEAD)
  "${G[@]}" push -q origin "hotfix/$1"
  git -C "$R/clone" fetch -q origin
}

# ---- AC9: one open release branch, one held ----
repos flow
main_before=$(og rev-parse main); dev_before=$(og rev-parse develop); rel_before=$(og rev-parse release/v1.2)
held_before=$(og rev-parse release/v1.0); hot_before=$(og rev-parse hotfix/fix)
run_hotfix_merge "$H"
main_after=$(og rev-parse main)
check "AC9 exit 0 when every merge is done" is "$rc" 0
check "AC9 main gains one merge commit: its old tip first, the hotfix commit second" \
  merged_into main "$main_before" "$H"
check "AC9 main ends with the hotfix's VERSION (1.1.1)" has main VERSION 1.1.1
check "AC9 ... and holds the hotfix's file" has main h.txt h
check "AC9 develop gains one merge commit: its old tip first, main's new tip (not the hotfix) second" \
  merged_into develop "$dev_before" "$main_after"
check "AC9 develop keeps its own VERSION (1.3.0)" has develop VERSION 1.3.0
check "AC9 ... and holds the hotfix's and main's files and its own" has develop h.txt h
check "AC9 ... m.txt" has develop m.txt m
check "AC9 ... d.txt" has develop d.txt d
check "AC9 the open release branch gains one merge commit: old tip first, main's new tip second" \
  merged_into release/v1.2 "$rel_before" "$main_after"
check "AC9 the open release branch keeps its own VERSION (1.2.0)" has release/v1.2 VERSION 1.2.0
check "AC9 ... and holds the hotfix's file" has release/v1.2 h.txt h
check "AC9 a release branch main already holds (release/v1.0) is left alone" unchanged release/v1.0 "$held_before"
check "AC9 the hotfix branch itself is not touched" unchanged hotfix/fix "$hot_before"
check "AC9 main's merge commit is GitHub's, signed with the web-flow key" merged_by_github main
check "AC9 develop's merge commit is GitHub's, signed" merged_by_github develop
check "AC9 the release branch's merge commit is GitHub's, signed" merged_by_github release/v1.2
check "AC9 no temporary branch is left on origin" no_tmp_branch
# a run started again changes nothing
refs_before=$(refs_of_origin)
run_hotfix_merge "$H"
check "AC9 a second run exits 0" is "$rc" 0
check "AC9 a second run changes nothing on origin" is "$(refs_of_origin)" "$refs_before"
run_hotfix_merge "$H"
check "AC9 a third run exits 0" is "$rc" 0
check "AC9 a third run changes nothing either" is "$(refs_of_origin)" "$refs_before"

# ---- zero release branches ----
repos none "" ""
main_before=$(og rev-parse main); dev_before=$(og rev-parse develop)
run_hotfix_merge "$H"
check "AC9 no release branch: exit 0" is "$rc" 0
check "AC9 no release branch: main is merged" merged_into main "$main_before" "$H"
check "AC9 no release branch: develop keeps its VERSION" has develop VERSION 1.3.0
check "AC9 no release branch: develop got main's new tip" merged_into develop "$dev_before" "$(og rev-parse main)"
check "AC9 no release branch: no release branch appears" test -z "$(og for-each-ref 'refs/heads/release/*')"

# ---- one release branch, and it is held by main ----
repos only-held "" "v1.0"
rel_before=$(og rev-parse release/v1.0)
run_hotfix_merge "$H"
check "AC9 only a held release branch: exit 0" is "$rc" 0
check "AC9 ... main is merged" has main VERSION 1.1.1
check "AC9 ... develop is merged" has develop VERSION 1.3.0
check "AC9 ... the release branch is untouched" unchanged release/v1.0 "$rel_before"
# a release branch at main's old tip is held too
repos held-at-tip "" ""
og branch release/v1.1 "$M1"; git -C "$R/clone" fetch -q origin
run_hotfix_merge "$H"
check "AC9 a release branch at main's old tip is held by main: exit 0" is "$rc" 0
check "AC9 ... and left alone" unchanged release/v1.1 "$M1"

# ---- two open release branches, one held ----
repos two-open "v1.2 v1.3" "v1.0"
r2_before=$(og rev-parse release/v1.2); r3_before=$(og rev-parse release/v1.3); held_before=$(og rev-parse release/v1.0)
run_hotfix_merge "$H"
main_after=$(og rev-parse main)
check "AC9 two open release branches: exit 0" is "$rc" 0
check "AC9 ... release/v1.2 gets main's new tip as a merge commit" merged_into release/v1.2 "$r2_before" "$main_after"
check "AC9 ... and keeps its own VERSION" has release/v1.2 VERSION 1.2.0
check "AC9 ... release/v1.3 too" merged_into release/v1.3 "$r3_before" "$main_after"
check "AC9 ... with its own VERSION" has release/v1.3 VERSION 1.3.0
check "AC9 ... and the held one is left alone" unchanged release/v1.0 "$held_before"

# ---- VERSION changed on both sides: the hotfix's wins in main, each other branch keeps its own ----
repos main-moved "v1.2"
"${G[@]}" checkout -q main; echo 1.1.5 > "$R/seed/VERSION"; echo later > "$R/seed/later.txt"
"${G[@]}" add -A; "${G[@]}" commit -q -m "main moved on and changed VERSION"; "${G[@]}" push -q origin main
git -C "$R/clone" fetch -q origin
main_before=$(og rev-parse main); dev_before=$(og rev-parse develop); rel_before=$(og rev-parse release/v1.2)
run_hotfix_merge "$H"
check "AC9 main moved on with another VERSION: exit 0" is "$rc" 0
check "AC9 ... main gets one merge commit" merged_into main "$main_before" "$H"
check "AC9 ... with the hotfix's VERSION (1.1.1), not its own 1.1.5" has main VERSION 1.1.1
check "AC9 ... and its own later.txt" has main later.txt later
check "AC9 ... develop keeps 1.3.0" has develop VERSION 1.3.0
check "AC9 ... the release branch keeps 1.2.0" has release/v1.2 VERSION 1.2.0
check "AC9 ... develop got main's new tip" merged_into develop "$dev_before" "$(og rev-parse main)"
check "AC9 ... and so did the release branch" is "$(og rev-parse release/v1.2^2)" "$(og rev-parse main)"

# ---- develop not bumped yet: its VERSION equals the merge base's, the hotfix raised main's ----
repos develop-unbumped "v1.2"
"${G[@]}" checkout -q -B develop "$B"; echo d > "$R/seed/d.txt"
"${G[@]}" add -A; "${G[@]}" commit -q -m "develop moves, VERSION untouched"
"${G[@]}" push -q -f origin develop
git -C "$R/clone" fetch -q origin
dev_before=$(og rev-parse develop)
run_hotfix_merge "$H"
check "AC9 develop not bumped: exit 0" is "$rc" 0
check "AC9 ... main has the hotfix's VERSION" has main VERSION 1.1.1
check "AC9 ... develop merged main's tip" merged_into develop "$dev_before" "$(og rev-parse main)"
check "AC9 ... develop keeps its own VERSION (1.0.0), not main's 1.1.1" has develop VERSION 1.0.0
check "AC9 ... and holds the hotfix's file" has develop h.txt h

# ---- the hotfix commit is already in main: nothing to do for main, exit 0 ----
repos already-held
og update-ref refs/heads/main "$H"
git -C "$R/clone" fetch -q origin
run_hotfix_merge "$H"
check "AC9 main already holds the hotfix commit: exit 0" is "$rc" 0
check "AC9 ... main is not merged again" is "$(og rev-parse main)" "$H"
check "AC9 ... develop still gets main's tip" is "$(og rev-parse develop^2)" "$H"
check "AC9 ... and so does the open release branch" is "$(og rev-parse release/v1.2^2)" "$H"

# ---- conflicts: a file other than VERSION stops the run; what is done stays, nothing after it is merged ----
repos conflict-main
push_clash clash
refs_before=$(refs_of_origin)
run_hotfix_merge "$HC"
check "AC9 a conflict in conf.txt when merging into main: exit 1" is "$rc" 1
check "AC9 ... every ref of origin is as before" is "$(refs_of_origin)" "$refs_before"

repos conflict-develop
main_before=$(og rev-parse main); dev_before=$(og rev-parse develop); rel_before=$(og rev-parse release/v1.2)
push_clash clash develop
dev_before=$(og rev-parse develop)
run_hotfix_merge "$HC"
check "AC9 a conflict in conf.txt when merging into develop: exit 1" is "$rc" 1
check "AC9 ... main, merged before it, stays merged (the hotfix commit is its second parent)" \
  merged_into main "$main_before" "$HC"
check "AC9 ... develop is unchanged" unchanged develop "$dev_before"
check "AC9 ... and the open release branch after it is not merged" unchanged release/v1.2 "$rel_before"
run_hotfix_merge "$HC"
check "AC9 started again with the conflict still there: exit 1 again" is "$rc" 1
check "AC9 ... still nothing merged after it" unchanged release/v1.2 "$rel_before"

repos conflict-release "v1.2 v1.3"
main_before=$(og rev-parse main); r3_before=$(og rev-parse release/v1.3)
push_clash clash release/v1.2
r2_before=$(og rev-parse release/v1.2)
run_hotfix_merge "$HC"
check "AC9 a conflict in conf.txt when merging into release/v1.2: exit 1" is "$rc" 1
check "AC9 ... main, merged before it, stays merged" merged_into main "$main_before" "$HC"
check "AC9 ... develop, merged before it, stays merged" is "$(og rev-parse develop^2)" "$(og rev-parse main)"
check "AC9 ... release/v1.2 is unchanged" unchanged release/v1.2 "$r2_before"
check "AC9 ... and release/v1.3, after it, is not merged" unchanged release/v1.3 "$r3_before"

# ---- a ref GitHub refuses to move: exit 1, the earlier ones stay done ----
repos develop-protected
main_before=$(og rev-parse main); dev_before=$(og rev-parse develop); rel_before=$(og rev-parse release/v1.2)
FAKE_GH_PROTECTED=develop run_hotfix_merge "$H"
check "AC9 GitHub refuses to move develop: exit 1" is "$rc" 1
check "AC9 ... main is merged" merged_into main "$main_before" "$H"
check "AC9 ... develop is unchanged" unchanged develop "$dev_before"
check "AC9 ... the release branch after it is not merged" unchanged release/v1.2 "$rel_before"
check "AC9 ... no temporary branch is left on origin" no_tmp_branch

echo "release-merge-hotfix: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
