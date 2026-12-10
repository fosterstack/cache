#!/usr/bin/env bash
# proves: REQ-REL-018-AC4, REQ-REL-018-AC5, REQ-REL-018-AC6, REQ-REL-018-AC7, REQ-REL-018-AC13
# The hotfix start of Release (REQ-REL-018): bin/release-tag-verify.sh --hotfix hotfix/NAME checks a hotfix branch
# before anything
# that holds a key starts and writes ./candidate.json (AC4-AC6). It writes no tag request: the signing job makes the tag
# itself.
# A tag of that name already in the clone is refused when it names another commit than the branch tip or has a published
# release,
# and accepted when it names the tip and the releases API answers 404 (AC13). The run list is never read. A tag signed
# by the
# release key alone is no start: bin/release-tag-verify.sh vX.Y.Z refuses it like any tag no allowed signer signed, and
# still
# accepts the owner's key only, on the tip of release/vX.Y (AC7).
# Every case builds a real throwaway origin (bare) and clone with ssh-signed tags and commits and a gpg-signed commit;
# the keys,
# the fake `gh` and `skopeo` and the helpers are in bin/release-verify-test-lib.sh, shared with
# bin/release-tag-verify-test.sh.
# The owner's tag key is `good` (listed in origin/main:.github/policy/allowed_signers, which also signs the commits).
# The release
# key is `rel`, listed in origin/main:.github/policy/release_tag_signer as one line `PRINCIPAL ssh-rsa KEY`.
# Each refusal is proved FOR THE REASON NAMED: exit 1, exactly one stderr line "release-tag-verify: ...", that names the
# problem
# (any of the words listed for the case, so the wording stays the script's), and none of candidate.json, tag-request,
# ./hotfix.
# Needs git, gpg, ssh-keygen, jq.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/release-tag-verify.sh"
. "$here/release-verify-test-lib.sh"

# hot_standard NAME [MAINVERSION [HOTFIXVERSION]]: main, and branch hotfix/fix-a from main's tip with two signed commits
# (the owner's
# ssh key, then GitHub's web-flow key), the first raising VERSION by one patch (default 1.1.0 -> 1.1.1); both CI runs
# green and both
# candidates present on its tip. Leaves the seed on the branch at its tip, nothing pushed yet.
hot_standard() {
  local mv=${2:-1.1.0} hv=${3:-}
  [ -n "$hv" ] || hv="${mv%.*}.$(( ${mv##*.} + 1 ))"
  new_repo "$1" "$mv"
  "${S[@]}" checkout -q -b hotfix/fix-a
  echo "$hv" > "$R/seed/VERSION"; cm good "the fix: VERSION $hv"
  first=$("${S[@]}" rev-parse HEAD)
  cm webflow "second commit, made by GitHub's web-flow"
  tip=$("${S[@]}" rev-parse HEAD); hver=$hv
  green "$tip"; candidates "$hv" "$tip"
}

# ======================= AC4: a hotfix branch as release needs it =======================
hot_standard accept; publish; run_verify --hotfix hotfix/fix-a
accepted_candidate "AC4 a good hotfix branch (main inside, VERSION a patch above, signed, green, candidates)" \
  v1.1.1 1.1.1 "$tip"
if had_call "repos/fosterstack/cache/commits/$tip/check-runs"
then ok "AC4 the check runs asked for are the branch tip's"
else bad "AC4 gh was not asked for the check runs of $tip: $(cat "$FIX/calls.log")"
fi
if grep -q "docker://ghcr.io/fosterstack/cache-candidates:$(candidate_tag 1.1.1 "$tip")\$" "$FIX/calls.log" \
  && had_call "docker://ghcr.io/fosterstack/cache-candidates:$(candidate_tag 1.1.1 "$tip")-fips"
then ok "AC4 the registry was asked for 1.1.1-g<12 hex> and 1.1.1-g<12 hex>-fips"
else bad "AC4 skopeo was not asked for the two candidate tags: $(cat "$FIX/calls.log")"
fi
if [ "$(git -C "$R/origin.git" tag -l | wc -l)" = 0 ] \
  && [ -z "$(git -C "$R/clone" tag -l)" ]
then ok "AC4 the check makes no tag"
else bad "AC4 a tag exists after the hotfix check"
fi

hot_standard accept-ten 1.1.9; publish; run_verify --hotfix hotfix/fix-a
accepted_candidate "AC4 a patch number is compared as a number: 1.1.9 -> 1.1.10" v1.1.10 1.1.10 "$tip"

hot_standard accept-one-commit
"${S[@]}" reset -q --hard main
echo 1.1.1 > "$R/seed/VERSION"
cm webflow "one commit only, by the web-flow key"
tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"; publish; run_verify --hotfix hotfix/fix-a
accepted_candidate "AC4 a hotfix branch of one web-flow commit" v1.1.1 1.1.1 "$tip"

hot_standard accept-unsigned-base; publish; run_verify --hotfix hotfix/fix-a
# a hotfix's commits since main are the ones checked: the unsigned base is main's and never is
accepted_candidate "AC4 commits reachable from main (the unsigned base) are not checked" v1.1.1 1.1.1 "$tip"

# the signers and the web-flow key come from origin/main, never from the branch's own tree
hot_standard own-tree-signers; "${S[@]}" reset -q --hard main
echo 1.1.1 > "$R/seed/VERSION"
: > "$R/seed/.github/policy/allowed_signers"
cp "$work/keys/other.pub" "$R/seed/.github/policy/github-web-flow.gpg"
cm good "the branch's own tree lists no signer and carries another web-flow key"
cm webflow "web-flow commit, verified with main's pinned key"
tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"; publish; run_verify --hotfix hotfix/fix-a
accepted_candidate "AC4 the signers and the web-flow key are read from origin/main, not from the branch's tree" \
  v1.1.1 1.1.1 "$tip"

# ======================= AC5: the branch name, main's tip, VERSION, the tag =======================
# names that are not hotfix/NAME: the branch exists where git allows its name, and is otherwise as good as a hotfix
# branch
name_case() { # name_case NAME ARG [WORDS]
  hot_standard "name-$1"
  "${S[@]}" branch release/v1.2 hotfix/fix-a
  "${S[@]}" branch feature/x hotfix/fix-a
  "${S[@]}" branch hotfix/a/b hotfix/fix-a
  "${S[@]}" branch -f hotfix-fix hotfix/fix-a
  "${S[@]}" branch hotfix/-lead hotfix/fix-a 2> /dev/null \
    || true
  publish; run_verify --hotfix "$2"
  refused "AC5 the branch name $1 is not hotfix/NAME" "${3:-$2}"
}
name_case "release/v1.2" release/v1.2
name_case "feature/x" feature/x
name_case "main" main
name_case "hotfix/ alone" "hotfix/" "hotfix"
name_case "hotfix/a/b (two levels)" hotfix/a/b
name_case "hotfix-fix (no slash)" hotfix-fix
name_case "a name with a space" "hotfix/fix a" "hotfix/fix a|name|branch"
name_case "a leading dash on the whole name" "-hotfix/fix-a" "-hotfix/fix-a|name|branch"
name_case "a leading dash on NAME" "hotfix/-lead" "hotfix/-lead|name|branch"
name_case "the empty name" "" "hotfix|name|branch"
hot_standard no-name; publish; run_verify --hotfix
refused "AC5 --hotfix with no branch name" "hotfix|name|branch"
hot_standard no-flag-value; publish; run_verify --hotfix --hotfix
refused "AC5 --hotfix followed by another flag" "hotfix|name|branch"

hot_standard no-such-branch; publish; run_verify --hotfix hotfix/does-not-exist
refused "AC5 the branch hotfix/does-not-exist does not exist" "hotfix/does-not-exist"

# main's tip must be inside the branch
hot_standard main-moved
"${S[@]}" checkout -q main
echo "main moves on" > "$R/seed/m.txt"
"${S[@]}" add -A
"${S[@]}" -c commit.gpgsign=false commit -q -m "main moves after the hotfix was made"
"${S[@]}" checkout -q hotfix/fix-a; publish; run_verify --hotfix hotfix/fix-a
refused "AC5 main has a commit the hotfix branch does not hold" "main|tip|behind|base|contain"
hot_standard not-from-main
"${S[@]}" checkout -q --orphan unrelated
"${S[@]}" rm -rfq . 2> /dev/null \
  || true
mkdir -p "$R/seed/.github/policy"
printf '%s\n' "owner namespaces=\"git\" $(pub good)" > "$R/seed/.github/policy/allowed_signers"
echo 1.1.1 > "$R/seed/VERSION"
cm good "an unrelated root commit"
"${S[@]}" branch -M hotfix/orphan
tip=$("${S[@]}" rev-parse HEAD)
green "$tip"
candidates 1.1.1 "$tip"
publish
run_verify --hotfix hotfix/orphan
refused "AC5 a branch that shares no history with main" "main|tip|base|contain"

# version_case NAME VERSION_TEXT [MAINVERSION]: a hotfix branch whose tip commit sets VERSION to the text
version_case() {
  hot_standard "version-$1" "${3:-1.1.0}"
  printf '%s\n' "$2" > "$R/seed/VERSION"
  cm good "VERSION $1"
  tip=$("${S[@]}" rev-parse HEAD)
  green "$tip"
  candidates "${2%%$'\n'*}" "$tip"
  publish; run_verify --hotfix hotfix/fix-a
  refused "AC5 VERSION $1" "version"
}
version_case "is main's own (1.1.0)" 1.1.0
version_case "is two patches above main's (1.1.2)" 1.1.2
version_case "is a minor above main's (1.2.0)" 1.2.0
version_case "is a minor above and a patch (1.2.1)" 1.2.1
version_case "is a major above main's (2.0.0)" 2.0.0
version_case "is below main's (1.1.0 on main 1.1.5: 1.1.4)" 1.1.4 1.1.5
version_case "is a minor below main's (1.0.1)" 1.0.1
version_case "is not plain: 1.1.1-rc.1" 1.1.1-rc.1
version_case "is not plain: v1.1.1" v1.1.1
version_case "is not plain: 1.1" 1.1
version_case "is not plain: 1.1.1.1" 1.1.1.1
version_case "is not plain: 1.1.x" 1.1.x
version_case "is not plain: empty" ""
version_case "is not plain: two lines" $'1.1.1\n1.1.2'
version_case "is not plain: 1.1.1 with a suffix word" "1.1.1 beta"
version_case "numeric, not text: 1.1.10 when main is 1.1.1 (nine patches above)" 1.1.10 1.1.1
hot_standard version-main-not-plain 1.1.x 1.1.1; publish; run_verify --hotfix hotfix/fix-a
refused "AC5 main's own VERSION is not plain x.y.z" "version"

# AC13: a tag of the hotfix's name that is in the clone is refused when it names another commit than the branch tip or
# has a
# published release; it is accepted when it names the tip and the releases API answers 404 (GitHub's tag lookup does not
# return a
# draft, so a draft counts as no published release: a retry must reach build). Any other answer is refused. The run list
# is never
# read: the fake gh fails the case if `actions/runs` is asked for.
hot_standard tag-other-commit
"${S[@]}" tag -a -m "an earlier tag of the same name" v1.1.1 main
publish
run_verify --hotfix hotfix/fix-a
refused "AC13 the tag v1.1.1 stands on another commit than the tip" "v1.1.1"
hot_standard tag-other-commit-light; "${S[@]}" tag v1.1.1 main; publish; run_verify --hotfix hotfix/fix-a
refused "AC13 a lightweight tag v1.1.1 stands on another commit than the tip" "v1.1.1"
hot_standard tag-at-tip
"${S[@]}" tag -a -m "already cut" v1.1.1 hotfix/fix-a
publish
run_verify --hotfix hotfix/fix-a
accepted_candidate "AC13 the tag v1.1.1 stands on this very tip and no release carries it (404): started again" \
  v1.1.1 1.1.1 "$tip"
if had_call "releases/tags/v1.1.1"; then ok "AC13 the published releases were asked about the tag at the tip"
else bad "AC13 gh was not asked for releases/tags/v1.1.1: $(cat "$FIX/calls.log")"; fi
if had_call "actions/runs"
then bad "AC13 the run list was read: $(cat "$FIX/calls.log")"
else ok "AC13 the run list is never read"
fi
hot_standard tag-published; "${S[@]}" tag -a -m "earlier" v1.1.1 hotfix/fix-a; : > "$FIX/published-v1.1.1"; publish
run_verify --hotfix hotfix/fix-a
refused "AC13 the tag v1.1.1 stands on the tip and a published release carries it (200)" "published"
hot_standard tag-published-other-commit; "${S[@]}" tag -a -m "earlier" v1.1.1 main; : > "$FIX/published-v1.1.1"; publish
run_verify --hotfix hotfix/fix-a
refused "AC13 the tag v1.1.1 stands on another commit and a published release carries it" "v1.1.1|published"
for mode in 502 net; do
  hot_standard "tag-lookup-$mode"; "${S[@]}" tag -a -m "earlier" v1.1.1 hotfix/fix-a; : > "$FIX/lookup-$mode"; publish
  run_verify --hotfix hotfix/fix-a
  refused "AC13 the tag v1.1.1 stands on the tip and the release lookup answers $mode: stop" "release|read|lookup"
done
hot_standard tag-other-exists; "${S[@]}" tag -a -m "other" v1.1.2 main; publish; run_verify --hotfix hotfix/fix-a
accepted_candidate "AC5 a tag of another version (v1.1.2) is no obstacle" v1.1.1 1.1.1 "$tip"

# ======================= AC6: the commits, the CI runs, the candidates =======================
for who in none other rogue; do
  hot_standard "bad-first-$who"; "${S[@]}" reset -q --hard main; echo 1.1.1 > "$R/seed/VERSION"
  cm "$who" "the offending commit ($who)"; bad_sha=$("${S[@]}" rev-parse HEAD)
  cm good "a good commit on top"; cm webflow "another good commit on top"
  tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"; publish; run_verify --hotfix hotfix/fix-a
  case "$who" in
    none) what="unsigned" ;;
    other) what="signed by an ssh key main does not list" ;;
    rogue) what="signed with a gpg key that is not the pinned web-flow key" ;;
  esac
  refused "AC6 the first commit of the hotfix is $what" "${bad_sha:0:7}|commit|sign"
done
hot_standard bad-tip
"${S[@]}" reset -q --hard "$first"
echo 1.1.1 > "$R/seed/VERSION"
cm none "the tip itself is unsigned"
tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"; publish; run_verify --hotfix hotfix/fix-a
refused "AC6 the tip of the hotfix is unsigned" "${tip:0:7}|commit|sign"
for who in good webflow; do
  hot_standard "tampered-$who"; "${S[@]}" reset -q --hard main; echo 1.1.1 > "$R/seed/VERSION"
  cm "$who" "signed, then changed"
  orig=$("${S[@]}" rev-parse HEAD)
  t=$(tamper "$orig")
  "${S[@]}" reset -q --hard "$t"
  cm good "a good commit on top"
  tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"; publish; run_verify --hotfix hotfix/fix-a
  refused "AC6 a commit by an allowed signer ($who) whose signature does not verify" "${t:0:7}|commit|sign"
done
hot_standard release-key-commit-from-branch-tree; "${S[@]}" reset -q --hard main; echo 1.1.1 > "$R/seed/VERSION"
printf '%s\n' "owner namespaces=\"git\" $(pub good)" "rogue namespaces=\"git\" $(pub other)" \
  > "$R/seed/.github/policy/allowed_signers"
cm good "adds the rogue key to the branch's own signer list"
cm other "signed by the key the branch's own tree lists"
bad_sha=$("${S[@]}" rev-parse HEAD)
tip=$bad_sha; green "$tip"; candidates 1.1.1 "$tip"; publish; run_verify --hotfix hotfix/fix-a
refused "AC6 a commit signed by a key only the branch's own allowed_signers lists" "${bad_sha:0:7}|commit|sign"

# commit_signers.txt: a commit signed by a key listed only there is accepted; origin/main without the file is an error
hot_standard lane-commit
"${S[@]}" reset -q --hard main
echo 1.1.1 > "$R/seed/VERSION"
cm lane "signed by the lane key, listed only in commit_signers.txt"
tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"; publish; run_verify --hotfix hotfix/fix-a
accepted_candidate "AC6 a commit signed by a key listed only in commit_signers.txt is accepted" v1.1.1 1.1.1 "$tip"
hot_standard cs-missing
"${S[@]}" checkout -q main
"${S[@]}" rm -q .github/policy/commit_signers.txt
"${S[@]}" -c commit.gpgsign=false commit -q -m "main without commit_signers.txt"
"${S[@]}" checkout -q hotfix/fix-a
"${S[@]}" reset -q --hard main
echo 1.1.1 > "$R/seed/VERSION"
cm good "the fix"
tip=$("${S[@]}" rev-parse HEAD)
green "$tip"
candidates 1.1.1 "$tip"
publish; run_verify --hotfix hotfix/fix-a
refused "AC6 origin/main without commit_signers.txt is an error" "commit_signers.txt"

checks_case() { # checks_case NAME WORDS "check run lines"...
  local name=$1 words=$2; shift 2
  hot_standard "checks-$name"; checkruns "$tip" "$@"; publish; run_verify --hotfix hotfix/fix-a
  if [ "$words" = ok ]; then accepted_candidate "AC6 $name" v1.1.1 1.1.1 "$tip"; else refused "AC6 $name" "$words"; fi
}
checks_case "ci (amd64) is missing" "ci (amd64)" "ci (arm64) completed success"
checks_case "ci (arm64) is missing" "ci (arm64)" "ci (amd64) completed success"
checks_case "no check runs at all" "ci (amd64)"
checks_case "ci (amd64) is not completed (in_progress)" "ci (amd64)" \
  "ci (amd64) in_progress null" "ci (arm64) completed success"
checks_case "ci (arm64) is not completed (queued)" "ci (arm64)" "ci (amd64) completed success" "ci (arm64) queued null"
checks_case "ci (amd64) failed" "ci (amd64)" "ci (amd64) completed failure" "ci (arm64) completed success"
checks_case "ci (arm64) was cancelled" "ci (arm64)" "ci (amd64) completed success" "ci (arm64) completed cancelled"
checks_case "ci (arm64) was skipped" "ci (arm64)" "ci (amd64) completed success" "ci (arm64) completed skipped"
checks_case "other checks of the tip do not matter" ok \
  "ci (amd64) completed success" "ci (arm64) completed success" "candidate completed success" "lint completed failure"
checks_case "candidate is missing" "candidate" "ci (amd64) completed success" "ci (arm64) completed success"
checks_case "candidate is skipped" "candidate" "ci (amd64) completed success" "ci (arm64) completed success" \
  "candidate completed skipped"
checks_case "candidate failed" "candidate" "ci (amd64) completed success" "ci (arm64) completed success" \
  "candidate completed failure"
# green on an earlier commit of the branch only: the checks must be those of the latest commit
hot_standard checks-earlier-only
rm -f "$FIX/checkruns-$tip.json"
green "$first"
publish
run_verify --hotfix hotfix/fix-a
refused "AC6 both CI runs passed on an earlier commit of the branch only, none on the tip" "ci (amd64)|ci (arm64)|check"
hot_standard checks-earlier-green-tip-red
green "$first"
checkruns "$tip" "ci (amd64) completed failure" "ci (arm64) completed success"
publish
run_verify --hotfix hotfix/fix-a
refused "AC6 green on an earlier commit, ci (amd64) red on the tip" "ci (amd64)"
hot_standard checks-main-tip-green
checkruns "$tip"
green "$("${S[@]}" rev-parse main)"
publish
run_verify --hotfix hotfix/fix-a
refused "AC6 both CI runs passed on main's tip only" "ci (amd64)|ci (arm64)|check"

cand_case() { # cand_case NAME TAGSUFFIX "ERR text"|absent   (the refusal must name the candidate tag with its suffix)
  local name=$1 suffix=$2 how=$3
  hot_standard "cand-$name"
  local t; t=$(candidate_tag 1.1.1 "$tip")$suffix
  if [ "$how" = absent ]; then rm -f "$FIX/registry/$t"; else printf '%s\n' "$how" > "$FIX/registry/$t"; fi
  publish; run_verify --hotfix hotfix/fix-a
  refused "AC6 $name" "$t"
}
cand_case "the production candidate tag is not in the registry" "" absent
cand_case "the fips candidate tag is not in the registry" "-fips" absent
cand_case "the registry refuses the production tag with unauthorized" "" "ERR unauthorized: authentication required"
cand_case "the registry answers the fips tag with a server error" "-fips" \
  "ERR received unexpected HTTP status: 500 Internal Server Error"
hot_standard cand-earlier-only
rm -f "$FIX/registry/"*
candidates 1.1.1 "$first"
publish
run_verify --hotfix hotfix/fix-a
refused "AC6 the candidates exist for an earlier commit of the branch only" "$(candidate_tag 1.1.1 "$tip")"
hot_standard cand-wrong-version
rm -f "$FIX/registry/"*
candidates 1.1.0 "$tip"
publish
run_verify --hotfix hotfix/fix-a
refused "AC6 the candidates exist under main's version (1.1.0), not the hotfix's" "$(candidate_tag 1.1.1 "$tip")"

# a refusal on an earlier problem leaves the later services untouched: nothing is asked of the registry when the branch
# is no hotfix branch
hot_standard order; publish; run_verify --hotfix release/v1.2
if [ ! -s "$FIX/calls.log" ] \
  || ! grep -q '^skopeo ' "$FIX/calls.log"
then ok "AC5 a bad branch name is refused before the registry is asked anything"
else bad "AC5 the registry was asked about a bad branch name: $(cat "$FIX/calls.log")"
fi

# ======================= AC7: a tag signed by the release key alone is no start =======================
# tag_hot NAME KEY: hot_standard, then the tag v1.1.1 signed with KEY on the tip; published
tag_hot() { hot_standard "$1"; tag_signed v1.1.1 "$2"; publish; }
tag_hot tag-rel-on-tip rel; run_verify v1.1.1
not_listed "AC7 a tag signed by the release key on the tip of a hotfix branch that passes every check" v1.1.1
hot_standard tag-rel-on-release
"${S[@]}" checkout -q main
"${S[@]}" checkout -q -b release/v1.2
echo 1.2.0 > "$R/seed/VERSION"
cm good "release 1.2.0"; rtip=$("${S[@]}" rev-parse HEAD)
green "$rtip"; candidates 1.2.0 "$rtip"; tag_signed v1.2.0 rel; publish; run_verify v1.2.0
not_listed "AC7 the release key's tag on the tip of release/v1.2" v1.2.0
hot_standard tag-tree-lists; echo "release@fosterstack $(pub rel2)" > "$R/seed/.github/policy/release_tag_signer"
cm good "the branch lists rel2 as the release signer"
tip=$("${S[@]}" rev-parse HEAD)
green "$tip"
candidates 1.1.1 "$tip"
tag_signed v1.1.1 rel2
publish
run_verify v1.1.1
not_listed "AC7 a tag signed by a key only the branch's own release_tag_signer lists" v1.1.1

# other keys, other tag shapes: still refused for the reason the tag has
tag_hot tag-owner-on-hotfix good; run_verify v1.1.1
refused "AC7 a tag signed by the owner's key on a hotfix tip (no release branch holds it)" "release|branch|tip"
tag_hot tag-other-key other; run_verify v1.1.1
not_listed "AC7 a tag signed by a key in no signer file" v1.1.1
hot_standard tag-light; "${S[@]}" tag v1.1.1; publish; run_verify v1.1.1
refused "AC7 a lightweight tag on the tip of a hotfix branch" "v1.1.1|tag|annotated|sign"
hot_standard tag-unsigned; "${S[@]}" -c tag.gpgsign=false tag -a -m "release" v1.1.1; publish; run_verify v1.1.1
refused "AC7 an annotated tag with no signature on the tip of a hotfix branch" "v1.1.1|tag|sign"

# the owner's tag on release/vX.Y's tip behaves as REQ-REL-017 says: it passes, with a hotfix branch beside it or not
hot_standard owner-on-release
"${S[@]}" checkout -q main
"${S[@]}" checkout -q -b release/v1.2
echo 1.2.0 > "$R/seed/VERSION"
cm good "release 1.2.0"; cm webflow "second commit"
rtip=$("${S[@]}" rev-parse HEAD)
green "$rtip"
candidates 1.2.0 "$rtip"
tag_signed v1.2.0 good
publish
run_verify v1.2.0
accepted_candidate "AC7 the owner's tag on the tip of release/v1.2 passes, a hotfix branch beside it" \
  v1.2.0 1.2.0 "$rtip"
hot_standard owner-on-release-later
"${S[@]}" checkout -q main
"${S[@]}" checkout -q -b release/v1.2
echo 1.2.0 > "$R/seed/VERSION"
cm good "release 1.2.0"; tag_signed v1.2.0 good
cm good "a later commit"
rtip=$("${S[@]}" rev-parse HEAD)
green "$rtip"
candidates 1.2.0 "$rtip"
publish
run_verify v1.2.0
refused "AC7 the owner's tag, a later commit on release/v1.2: still refused" "release/v1.2|branch|tip|latest"

echo "release-hotfix-verify: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
