#!/usr/bin/env bash
# proves: REQ-REL-017-AC13, REQ-REL-017-AC14
# bin/release-merge.sh TARGET SOURCE_COMMIT incoming|keep MESSAGE: after a release, the tagged commit goes into main
# and main into develop, each as one merge commit (target tip first parent, source second), moved without force.
# VERSION is set from the chosen side after every merge: incoming = the source's, keep = the target's own.
# GitHub makes the commit (a fake gh, bin/release-merge-fake-gh.sh, signs it with a throwaway key standing in for
# web-flow), so release-tag-verify.sh accepts it. Any other conflict, an unverified commit, or a refused update
# exits 1 with origin's refs as before. Every case runs on a real bare origin and a clone; a race is made by a `git`
# shim that advances origin's branch after each fetch. Needs git, gpg, ssh-keygen, jq.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/release-merge.sh"
work=$(mktemp -d)
real_git=$(command -v git)
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=seed GIT_AUTHOR_EMAIL=seed@example.invalid
export GIT_COMMITTER_NAME=seed GIT_COMMITTER_EMAIL=seed@example.invalid
trap 'for h in "$work"/gpg-*; do gpgconf --homedir "$h" --kill all 2> /dev/null || true; done; rm -rf "$work"' EXIT
pass=0 failn=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

# the key standing in for GitHub's web-flow key (gpg-webflow signs, gpg-verify trusts only its public half)
mkdir -m 700 "$work/gpg-webflow" "$work/gpg-verify"
GNUPGHOME="$work/gpg-webflow" gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
  --quick-generate-key "GitHub <noreply@github.com>" ed25519 sign never 2> /dev/null
GNUPGHOME="$work/gpg-webflow" gpg --armor --export > "$work/webflow.pub.asc"
GNUPGHOME="$work/gpg-verify" gpg --batch --quiet --import "$work/webflow.pub.asc" 2> /dev/null
export FAKE_GH_GNUPGHOME="$work/gpg-webflow"
FAKE_GH_KEY=$(GNUPGHOME="$work/gpg-webflow" gpg --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')
export FAKE_GH_KEY
mkdir "$work/fakebin" "$work/keys"
cp "$here/release-merge-fake-gh.sh" "$work/fakebin/gh"
for k in owner lane; do ssh-keygen -q -t ed25519 -N '' -C "$k" -f "$work/keys/$k"; done
pub() { cut -d' ' -f1,2 "$work/keys/$1.pub"; }
cat > "$work/fakebin/skopeo" <<'SK'
#!/usr/bin/env bash
# any candidate tag is in the registry
echo "sha256:$(printf '%064d' 7)"
SK
chmod +x "$work/fakebin/gh" "$work/fakebin/skopeo"

# the git shim: after a successful `fetch`, and only when RACE_BRANCH is set, a new commit lands on origin's
# RACE_BRANCH (the target moved under the script)
mkdir "$work/shim"
cat > "$work/shim/git" <<SHIM
#!/usr/bin/env bash
"$real_git" "\$@" || exit \$?
if [ -n "\${RACE_BRANCH:-}" ]; then
  for a in "\$@"; do
    if [ "\$a" = fetch ]; then
      tree=\$("$real_git" --git-dir="\$RACE_ORIGIN" rev-parse "refs/heads/\$RACE_BRANCH^{tree}")
      c=\$(GIT_AUTHOR_NAME=racer GIT_COMMITTER_NAME=racer "$real_git" --git-dir="\$RACE_ORIGIN" \\
        commit-tree "\$tree" -p "refs/heads/\$RACE_BRANCH" -m "raced \$RANDOM")
      "$real_git" --git-dir="\$RACE_ORIGIN" update-ref "refs/heads/\$RACE_BRANCH" "\$c"
      echo "\$c" >> "\$RACE_LOG"
      break
    fi
  done
fi
SHIM
chmod +x "$work/shim/git"

# new_origin NAME: an empty bare origin O, a seed repository G, and the fake gh pointed at that origin
new_origin() {
  R="$work/$1"; mkdir -p "$R"
  O="$R/origin.git"; "$real_git" init -q --bare -b main "$O"
  "$real_git" init -q -b main "$R/seed"; G=("$real_git" -C "$R/seed")
  "${G[@]}" remote add origin "$O"
  export FAKE_GH_ORIGIN="$O" FAKE_GH_LOG="$R/gh.log"
  : > "$FAKE_GH_LOG"
}
# put FILE CONTENT MESSAGE: a commit on the seed's current branch
put() { echo "$2" > "$R/seed/$1"; "${G[@]}" add -A; "${G[@]}" commit -q -m "$3"; }
# repos NAME: new_origin with
#   base B (VERSION 1.0.0, conf.txt)    main: M1 (VERSION 1.1.0, m.txt)    develop: D1 (VERSION 1.3.0, d.txt)
#   release/v1.2: R1 (VERSION 1.2.0, r.txt) = the TAGGED commit, then R2 (later.txt), which the tag does not cover
# The clone is at R1 (detached), as the release workflow's checkout of the tag is, and has no local develop.
repos() {
  new_origin "$1"
  echo 1.0.0 > "$R/seed/VERSION"; put conf.txt base base; B=$("${G[@]}" rev-parse HEAD)
  echo 1.1.0 > "$R/seed/VERSION"; put m.txt m "main moves"
  "${G[@]}" checkout -q -b develop "$B"
  echo 1.3.0 > "$R/seed/VERSION"; put d.txt d "develop moves"
  "${G[@]}" checkout -q -b release/v1.2 "$B"
  echo 1.2.0 > "$R/seed/VERSION"; put r.txt r "release 1.2.0"; R1=$("${G[@]}" rev-parse HEAD)
  put later.txt later "a later commit on the release branch"; R2=$("${G[@]}" rev-parse HEAD)
  "${G[@]}" push -q origin main develop release/v1.2
  "$real_git" clone -q "$O" "$R/clone"; "$real_git" -C "$R/clone" checkout -q --detach "$R1"
}
og() { "$real_git" --git-dir="$O" "$@"; }
file_at() { og show "$1:$2" | tr -d '\n'; }                       # file_at REV PATH
refs_of_origin() { og for-each-ref --format='%(refname) %(objectname)'; }
# run_merge ARGS...: the script in the clone, with gh from the fake and an identity in the environment
run_merge() {
  rc=0
  ( cd "$R/clone" && PATH="$work/fakebin:$PATH" GH_TOKEN=test-token-not-real GITHUB_REPOSITORY=fosterstack/cache \
      GIT_AUTHOR_NAME="Release Author" GIT_AUTHOR_EMAIL=author@example.invalid \
      GIT_COMMITTER_NAME="Release Committer" GIT_COMMITTER_EMAIL=committer@example.invalid \
      bash "$script" "$@" ) > "$R/out" 2> "$R/err" || rc=$?
}
# merge_of BRANCH BEFORE SECOND: BRANCH gained exactly one merge commit, old tip first parent, SECOND the second
merge_of() {
  local after; after=$(og rev-parse "refs/heads/$1")
  [ "$(og rev-list --count --first-parent "$2..$after")" = 1 ] || return 1
  [ "$(og rev-list --parents -n1 "$after" | wc -w)" = 3 ] || return 1
  [ "$(og rev-parse "$after^1")" = "$2" ] && [ "$(og rev-parse "$after^2")" = "$3" ]
}
by_github() {
  [ "$(og log -1 --format='%an <%ae>|%cn <%ce>' "$1")" = "GitHub <noreply@github.com>|GitHub <noreply@github.com>" ]
}
web_flow_signed() { GNUPGHOME="$work/gpg-verify" "$real_git" --git-dir="$O" verify-commit "$1" > /dev/null 2>&1; }
no_tmp_branch() { [ -z "$(og for-each-ref 'refs/heads/release-merge-tmp/*')" ]; }
subject_is() { [ "$(og log -1 --format=%s "$1")" = "$2" ]; }
has() { [ "$(file_at "$1" "$2")" = "$3" ]; }                      # has REV PATH CONTENT
not_in() { ! og rev-list "$1" | grep -qx "$2"; }                  # not_in REV COMMIT
gh_called() { grep -q -- "$1" "$FAKE_GH_LOG"; }
is() { [ "$1" = "$2" ]; }

# ---- AC13: main with incoming, then develop with keep ----
repos flow
main_before=$(og rev-parse main); dev_before=$(og rev-parse develop)
run_merge main "$R1" incoming "Merge v1.2.0 into main"
check "AC13 merging the tagged commit into main exits 0" is "$rc" 0
main_after=$(og rev-parse main)
check "AC13 main gains one merge commit: old tip first, tagged commit second" merge_of main "$main_before" "$R1"
check "AC13 main ends with the release's VERSION (incoming), though main changed it too" has main VERSION 1.2.0
check "AC13 the files of both sides are in main" has main m.txt m
check "AC13 ... r.txt from the release too" has main r.txt r
check "AC13 the commit after the tag is not merged" not_in "$main_after" "$R2"
check "AC13 the merge commit's message is the MESSAGE given" subject_is main "Merge v1.2.0 into main"
check "AC13 the merge commit is authored and committed by GitHub, not the environment" by_github main
check "AC13 ... and carries the web-flow signature, checked with that key alone" web_flow_signed main
check "AC13 GitHub's api moved main" gh_called "refs/heads/main"
check "AC13 no temporary branch is left on origin" no_tmp_branch
check "AC13 develop was not touched by the first call" is "$(og rev-parse develop)" "$dev_before"

"$real_git" -C "$R/clone" fetch -q origin
run_merge develop "$main_after" keep "Merge main into develop"
check "AC13 merging main into develop exits 0" is "$rc" 0
check "AC13 develop gains one merge commit: old tip first, main's tip second" \
  merge_of develop "$dev_before" "$main_after"
check "AC13 develop keeps its own VERSION (keep), though main's differs" has develop VERSION 1.3.0
check "AC13 develop holds the release's files and its own" has develop r.txt r
check "AC13 ... d.txt" has develop d.txt d
check "AC13 ... m.txt" has develop m.txt m
check "AC13 develop's merge commit is GitHub's" by_github develop
check "AC13 ... with the web-flow signature" web_flow_signed develop
check "AC13 main is not changed by the second call" is "$(og rev-parse main)" "$main_after"
check "AC13 no temporary branch is left on origin after the second call" no_tmp_branch

# the same call again changes nothing and exits 0, saying why
refs_before=$(refs_of_origin)
run_merge main "$R1" incoming "Merge v1.2.0 into main"
check "AC13 a source the target already holds: exit 0" is "$rc" 0
check "AC13 ... it says 'release-merge: main already holds <commit>'" \
  grep -qxF "release-merge: main already holds $R1" "$R/out"
check "AC13 ... and changes nothing on origin" is "$(refs_of_origin)" "$refs_before"
run_merge develop "$main_after" keep "Merge main into develop"
check "AC13 develop already holds main's tip: exit 0" is "$rc" 0
check "AC13 ... nothing changed" is "$(refs_of_origin)" "$refs_before"

repos tip-held
refs_before=$(refs_of_origin)
run_merge main "$(og rev-parse main)" incoming "no merge"
check "AC13 a source equal to the target's tip: exit 0" is "$rc" 0
check "AC13 ... nothing changed" is "$(refs_of_origin)" "$refs_before"

# a release is always merged as a merge commit, never fast-forwarded
repos behind
og update-ref refs/heads/main "$B"
run_merge main "$R1" incoming "Merge v1.2.0 into main"
check "AC13 a target behind its source: still one merge commit, parents the old tip then the source" \
  merge_of main "$B" "$R1"

repos no-local-branch
"$real_git" -C "$R/clone" branch -D main > /dev/null 2>&1 || true
run_merge develop "$(og rev-parse main)" keep "Merge main into develop"
check "AC13 works from a detached clone with no local develop or main branch" \
  is "$(og rev-parse develop^2)" "$(og rev-parse main)"

# ---- AC13: VERSION is set from the chosen side after every merge ----
# vrepo NAME TVER SVER: B has VERSION 1.0.0; main (the target) and src (the source) each add a file, and each changes
# VERSION to TVER / SVER unless that is "same". The clone is at B.
vrepo() {
  new_origin "$1"
  echo 1.0.0 > "$R/seed/VERSION"; put a.txt a base; B=$("${G[@]}" rev-parse HEAD)
  "${G[@]}" checkout -q -b src
  [ "$3" = same ] || echo "$3" > "$R/seed/VERSION"
  put s.txt s "source moves"; SRC=$("${G[@]}" rev-parse HEAD)
  "${G[@]}" checkout -q main
  [ "$2" = same ] || echo "$2" > "$R/seed/VERSION"
  put t.txt t "target moves"
  "${G[@]}" push -q origin main src
  "$real_git" clone -q "$O" "$R/clone"
}
# vcase NAME MODE TVER SVER EXPECTED: one merge commit, both sides' files in it, VERSION as expected
vcase() {
  vrepo "$1" "$3" "$4"
  local before; before=$(og rev-parse main)
  run_merge main "$SRC" "$2" "Merge src"
  check "AC13 $2, target VERSION $3, source VERSION $4: exit 0" is "$rc" 0
  check "AC13 ... VERSION is $5" has main VERSION "$5"
  check "AC13 ... one merge commit and nothing after it" merge_of main "$before" "$SRC"
  check "AC13 ... s.txt of the source is merged" has main s.txt s
  check "AC13 ... t.txt of the target is kept" has main t.txt t
  check "AC13 ... made by GitHub" by_github main
}
vcase keep-source-only keep same 2.0.0 1.0.0
vcase keep-target-only keep 1.5.0 same 1.5.0
vcase keep-both keep 1.5.0 2.0.0 1.5.0
vcase incoming-both incoming 1.5.0 2.0.0 2.0.0
vcase incoming-source-only incoming same 2.0.0 2.0.0
vcase incoming-target-only incoming 1.5.0 same 1.0.0

# ---- AC14: conflicts, unverified commits and refused updates ----
refused_untouched() { # refused_untouched NAME: exit 1, a reason on stderr, origin's refs as before
  check "$1: exit 1" is "$rc" 1
  check "$1: stderr says why" test -s "$R/err"
  check "$1: every ref of origin is as before, no temporary branch" is "$(refs_of_origin)" "$refs_before"
}
conflict_case() { # both sides edit conf.txt (and VERSION); the script must exit 1 and change nothing
  repos "$1"
  "${G[@]}" checkout -q main; put conf.txt "main's edit" "main edits conf.txt"; "${G[@]}" push -q origin main
  "${G[@]}" checkout -q release/v1.2; put conf.txt "release's edit" "release edits conf.txt"
  tagged=$("${G[@]}" rev-parse HEAD); "${G[@]}" push -q origin release/v1.2
  "$real_git" -C "$R/clone" fetch -q origin
  refs_before=$(refs_of_origin)
  run_merge main "$tagged" "$2" "Merge into main"
  refused_untouched "AC14 a conflict in conf.txt ($2, VERSION conflicts too)"
}
conflict_case conflict-incoming incoming
conflict_case conflict-keep keep

repos conflict-only-other   # VERSION is not touched by either side, only conf.txt conflicts
"${G[@]}" checkout -q main; put conf.txt "main's edit" "main edits conf.txt"; "${G[@]}" push -q origin main
"${G[@]}" checkout -q -b release/v1.5 "$B"; put conf.txt "release's edit" "release edits conf.txt"
tagged=$("${G[@]}" rev-parse HEAD); "${G[@]}" push -q origin release/v1.5
"$real_git" -C "$R/clone" fetch -q origin; refs_before=$(refs_of_origin)
run_merge main "$tagged" incoming "Merge into main"
refused_untouched "AC14 a conflict in a file other than VERSION alone"

repos hook-refuses
cat > "$O/hooks/pre-receive" <<'HOOK'
#!/bin/sh
while read old new ref; do
  case "$ref" in refs/heads/release-merge-tmp/*) echo "remote: refused" >&2; exit 1 ;; esac
done
HOOK
chmod +x "$O/hooks/pre-receive"
refs_before=$(refs_of_origin)
run_merge main "$R1" incoming "Merge into main"
refused_untouched "AC14 origin refuses the push of the temporary branch (a hook)"

repos patch-refused
refs_before=$(refs_of_origin)
FAKE_GH_PROTECTED=main run_merge main "$R1" incoming "Merge into main"
refused_untouched "AC14 GitHub refuses to move main (protected)"

repos unverified
refs_before=$(refs_of_origin)
FAKE_GH_UNVERIFIED=1 run_merge main "$R1" incoming "Merge into main"
refused_untouched "AC14 GitHub's answer says the commit is not verified"

# the target moves after the script's fetch: the fast-forward refusal catches it; the target stays the racer's
race_case() { # race_case NAME TARGET MODE
  repos "$1"
  export RACE_ORIGIN="$O" RACE_BRANCH="$2" RACE_LOG="$R/race.log"; : > "$RACE_LOG"
  refs_before=$(refs_of_origin)
  PATH="$work/shim:$PATH" run_merge "$2" "$R1" "$3" "Merge into $2"
  unset RACE_BRANCH
  check "AC14 the $2 moved after the script's fetch: exit 1, never forced" is "$rc" 1
  check "AC14 ... $2 is left as the racer made it" is "$(og rev-parse "$2")" "$(tail -1 "$RACE_LOG")"
  check "AC14 ... no commit by GitHub is on it" is "$(og log "$2" --format=%an | grep -cx GitHub || true)" 0
  check "AC14 ... every other ref is as before, no temporary branch" \
    is "$(refs_of_origin | grep -v "^refs/heads/$2 ")" "$(echo "$refs_before" | grep -v "^refs/heads/$2 ")"
}
race_case race-main main incoming
race_case race-develop develop keep

repos bad-mode
refs_before=$(refs_of_origin)
run_merge main "$R1" sideways "Merge into main"
check "a mode other than incoming or keep is refused (non-zero)" test "$rc" != 0
check "... and nothing is pushed" is "$(refs_of_origin)" "$refs_before"

# ---- AC13: a merge made by the script passes release-tag-verify.sh's commit check ----
# flow_repo NAME script|unsigned: main (pinned policy files) has moved on from develop's base; develop holds lane-signed
# commits and gets main by the script's merge (or by an unsigned merge commit, as the old script made); release/v1.3
# adds an owner-signed commit setting VERSION 1.3.0, tagged v1.3.0 by the owner. vclone is checked out at the tag.
sign_with() { "${G[@]}" -c gpg.format=ssh -c "user.signingkey=$work/keys/$1" -c commit.gpgsign=true "${@:2}"; }
flow_repo() {
  new_origin "$1"
  mkdir -p "$R/seed/.github/policy"
  printf 'owner namespaces="git" %s\n' "$(pub owner)" > "$R/seed/.github/policy/allowed_signers"
  printf 'lane namespaces="git" %s\n' "$(pub lane)" > "$R/seed/.github/policy/commit_signers.txt"
  cp "$work/webflow.pub.asc" "$R/seed/.github/policy/github-web-flow.gpg"
  echo 1.2.0 > "$R/seed/VERSION"
  "${G[@]}" add -A; "${G[@]}" -c commit.gpgsign=false commit -q -m "main base (unsigned, never checked)"
  "${G[@]}" checkout -q -b develop
  echo d1 > "$R/seed/d.txt"; "${G[@]}" add -A; sign_with lane commit -q -m "develop work"
  echo d2 > "$R/seed/d.txt"; "${G[@]}" add -A; sign_with lane commit -q -m "more develop work"
  "${G[@]}" checkout -q main; put m.txt m "main moves on"
  "${G[@]}" push -q origin main develop
  if [ "$2" = script ]; then
    "$real_git" clone -q "$O" "$R/clone"
    run_merge develop "$(og rev-parse main)" keep "Merge main into develop"
  else
    "${G[@]}" checkout -q develop
    "${G[@]}" -c commit.gpgsign=false merge -q --no-ff -m "Merge main into develop" main
    "${G[@]}" push -q origin develop
  fi
  merge_commit=$(og rev-parse develop)
  "${G[@]}" fetch -q origin; "${G[@]}" checkout -q -B release/v1.3 origin/develop
  echo 1.3.0 > "$R/seed/VERSION"; "${G[@]}" add -A; sign_with owner commit -q -m "release 1.3.0"
  sign_with owner tag -s -m "release v1.3.0" v1.3.0
  "${G[@]}" push -q origin release/v1.3 v1.3.0
  "$real_git" clone -q "$O" "$R/vclone"; "$real_git" -C "$R/vclone" checkout -q --detach refs/tags/v1.3.0
}
run_verify() {
  rc=0
  ( cd "$R/vclone" && PATH="$work/fakebin:$PATH" GITHUB_REPOSITORY=fosterstack/cache GH_TOKEN=test-token-not-real \
      bash "$here/release-tag-verify.sh" v1.3.0 ) > "$R/vout" 2> "$R/verr" || rc=$?
}
flow_repo verify-script script
check "AC13 the script's merge of main into develop exits 0" is "$rc" 0
check "AC13 develop's tip is a merge commit by GitHub" by_github develop
run_verify
check "AC13 release-tag-verify accepts the release holding the script's merge commit" is "$rc" 0
check "AC13 ... and writes candidate.json" test -f "$R/vclone/candidate.json"
flow_repo verify-unsigned unsigned
run_verify
check "AC13 contrast: an unsigned merge commit is refused by release-tag-verify, exit 1" is "$rc" 1
check "AC13 ... naming that commit" grep -qF "$merge_commit" "$R/verr"
check "AC13 ... and no candidate.json" test ! -e "$R/vclone/candidate.json"

echo "release-merge: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
