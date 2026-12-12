#!/usr/bin/env bash
# proves: REQ-REL-017-AC3, REQ-REL-017-AC4, REQ-REL-017-AC5, REQ-REL-017-AC6, REQ-REL-017-AC7, REQ-REL-017-AC8
# bin/release-tag-verify.sh TAG: the release's first job checks the owner's tag, its commits and the candidate before
# anything holding
# a key starts. The owner's signed tag is the only start of this form: a tag signed by the release key alone is refused
# like any other.
# Every case builds a real throwaway origin (bare) and clone with ssh-signed tags and commits and a gpg-signed commit (a
# throwaway key
# stands in for GitHub's web-flow key, pinned on origin/main); bin/release-verify-test-lib.sh holds them, and the fake
# `gh` and
# `skopeo`, which answer from fixture files and log their calls, so nothing touches the network. Each refusal is proved
# FOR THE REASON
# NAMED: exit 1, exactly one stderr line "release-tag-verify: ..." that names the problem, and no candidate.json. Needs
# git, gpg,
# ssh-keygen, jq.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/release-tag-verify.sh"
. "$here/release-verify-test-lib.sh"

# release_branch: branch release/v1.2 from main with a signed commit that sets VERSION 1.2.0
release_branch() {
  "${S[@]}" checkout -q -b release/v1.2
  echo 1.2.0 > "$R/seed/VERSION"; cm good "release 1.2.0"
}
# a release branch with two signed commits on top of main: the owner's ssh key, then GitHub's web-flow key
# standard NAME: leaves the seed on release/v1.2 at its tip, everything green; no tag yet, nothing pushed
standard() {
  new_repo "$1"
  release_branch
  cm webflow "second commit, made by GitHub's web-flow"
  tip=$("${S[@]}" rev-parse HEAD)
  green "$tip"; candidates 1.2.0 "$tip"
}

# ---- AC3: everything as release needs it ----
standard accept; tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
accepted "AC3 a signed tag on the tip of release/v1.2, signed commits, green checks, both candidates"
ct=$(candidate_tag 1.2.0 "$tip")
want=$(jq -S -n --arg c "$tip" --arg p "$(digest_of "$ct")" --arg f "$(digest_of "$ct-fips")" \
  '{tag: "v1.2.0", commit: $c, version: "1.2.0", production: $p, fips: $f}')
if [ "$(jq -S . "$R/clone/candidate.json" 2> /dev/null)" = "$want" ]
then ok "AC3 candidate.json holds exactly the tag, the commit, the version and the two digests"
else bad "AC3 candidate.json is not what the notes define: $(cat "$R/clone/candidate.json" 2> /dev/null)"
fi
if had_call "repos/fosterstack/cache/commits/$tip/check-runs"
then ok "AC3 the check runs asked for are the tagged commit's"
else bad "AC3 gh was not asked for the check runs of $tip: $(cat "$FIX/calls.log")"
fi
if grep -q "docker://ghcr.io/fosterstack/cache-candidates:$(candidate_tag 1.2.0 "$tip")\$" "$FIX/calls.log" \
  && had_call "docker://ghcr.io/fosterstack/cache-candidates:$(candidate_tag 1.2.0 "$tip")-fips"
then ok "AC3 the registry was asked for x.y.z-g<12 hex> and x.y.z-g<12 hex>-fips"
else bad "AC3 skopeo was not asked for the two candidate tags: $(cat "$FIX/calls.log")"
fi

# the signers and the web-flow key come from origin/main, never from the tag's tree: a release branch that empties or
# replaces both files is still accepted
new_repo own-tree
release_branch
: > "$R/seed/.github/policy/allowed_signers"; cp "$work/keys/other.pub" "$R/seed/.github/policy/github-web-flow.gpg"
cm good "the tag's own tree lists no signer and carries another web-flow key"
cm webflow "web-flow commit, verified with main's pinned key"
tip=$("${S[@]}" rev-parse HEAD)
green "$tip"
candidates 1.2.0 "$tip"
tag_signed v1.2.0
publish v1.2.0
run_verify v1.2.0
accepted "AC4 the signers and the web-flow key are read from origin/main, not from the tag's own tree"

# ---- AC4: the tag ----
standard lightweight; "${S[@]}" tag v1.2.0; publish v1.2.0; run_verify v1.2.0
refused "AC4 a lightweight tag" v1.2.0

standard unsigned-annotated
"${S[@]}" -c tag.gpgsign=false tag -a -m "release" v1.2.0
publish v1.2.0
run_verify v1.2.0
refused "AC4 an annotated tag with no signature" v1.2.0

standard not-allowed; tag_signed v1.2.0 other; publish v1.2.0; run_verify v1.2.0
refused "AC4 a tag signed by a key origin/main's allowed_signers does not list" v1.2.0

# the tagged commit adds the rogue key to allowed_signers in its OWN tree and the tag is signed with it
new_repo tree-lists-it
release_branch
printf '%s\n' "owner namespaces=\"git\" $(pub good)" "rogue namespaces=\"git\" $(pub other)" \
  > "$R/seed/.github/policy/allowed_signers"
cm good "adds the rogue key to the tree's signer list"
tip=$("${S[@]}" rev-parse HEAD)
green "$tip"
candidates 1.2.0 "$tip"
tag_signed v1.2.0 other
publish v1.2.0
run_verify v1.2.0
refused "AC4 a tag signed by a key only the tag's own tree lists" v1.2.0

for bad_name in v1.2 1.2.0 v1.2.0-rc.1 v0.3.0-rc1 v1.2.0.1 v1.2.0x main; do
  standard "name-$bad_name"; tag_signed "$bad_name"; publish "$bad_name"; run_verify "$bad_name"
  refused "AC4 a tag named $bad_name is not vX.Y.Z" "$bad_name"
done

# ---- AC5: the branch and the version ----
standard later-commit; tag_signed v1.2.0
cm good "a later commit on the release branch"
later=$("${S[@]}" rev-parse HEAD)
green "$later"
candidates 1.2.0 "$later"
publish v1.2.0; run_verify v1.2.0
refused "AC5 a later commit exists on origin/release/v1.2" release/v1.2

standard no-branch; "${S[@]}" checkout -q -b elsewhere; tag_signed v1.2.0; "${S[@]}" push -q origin elsewhere
"${S[@]}" push -q origin --tags; git clone -q "$R/origin.git" "$R/clone"
git -C "$R/clone" checkout -q --detach refs/tags/v1.2.0; run_verify v1.2.0
refused "AC5 origin/release/v1.2 does not exist" release/v1.2

standard other-line   # a tag of line 1.3 on the tip of release/v1.2: the branch release/v1.3 does not exist
printf '1.3.0\n' > "$R/seed/VERSION"
cm good "VERSION says 1.3.0"
tip=$("${S[@]}" rev-parse HEAD)
green "$tip"
candidates 1.3.0 "$tip"
tag_signed v1.3.0; publish v1.3.0; run_verify v1.3.0
refused "AC5 the tag's line has no release branch (v1.3.0, only release/v1.2)" release/v1.3

standard version-differs
tag_signed v1.2.1
publish v1.2.1
run_verify v1.2.1   # the tag says 1.2.1, VERSION at the commit says 1.2.0
refused "AC5 the tag's version differs from VERSION at the tagged commit" version

# ---- AC6: the commits between main and the tag ----
for who in none other rogue; do
  new_repo "bad-first-$who"; release_branch
  cm "$who" "the offending commit ($who)"; bad_sha=$("${S[@]}" rev-parse HEAD)
  cm good "a good commit on top"; cm webflow "another good commit on top"
  tip=$("${S[@]}" rev-parse HEAD)
  green "$tip"
  candidates 1.2.0 "$tip"
  tag_signed v1.2.0
  publish v1.2.0
  run_verify v1.2.0
  case "$who" in
    none) what="unsigned" ;;
    other) what="signed by an ssh key main does not list" ;;
    rogue) what="signed with a gpg key that is not the pinned web-flow key" ;;
  esac
  refused "AC6 a commit in the middle of the range is $what" "${bad_sha:0:7}"
done

new_repo bad-tip; release_branch; cm none "the tagged commit itself is unsigned"
tip=$("${S[@]}" rev-parse HEAD)
green "$tip"
candidates 1.2.0 "$tip"
tag_signed v1.2.0
publish v1.2.0
run_verify v1.2.0
refused "AC6 the tagged commit itself is unsigned" "${tip:0:7}"

for who in good webflow; do
  new_repo "tampered-$who"; release_branch
  cm "$who" "signed, then changed"
  orig=$("${S[@]}" rev-parse HEAD)
  t=$(tamper "$orig")
  "${S[@]}" reset -q --hard "$t"
  cm good "a good commit on top"
  tip=$("${S[@]}" rev-parse HEAD)
  green "$tip"
  candidates 1.2.0 "$tip"
  tag_signed v1.2.0
  publish v1.2.0
  run_verify v1.2.0
  refused "AC6 a commit by an allowed signer ($who) whose signature does not verify" "${t:0:7}"
done

# ---- AC6: commit_signers.txt (commits only; both lists are read from origin/main) ----
new_repo lane-commit; release_branch; cm lane "a commit signed by the lane key, listed only in commit_signers.txt"
cm webflow "web-flow commit on top"
tip=$("${S[@]}" rev-parse HEAD)
green "$tip"
candidates 1.2.0 "$tip"
tag_signed v1.2.0
publish v1.2.0
run_verify v1.2.0
accepted "AC6 a commit signed by a key listed only in commit_signers.txt is accepted"

standard lane-tag; tag_signed v1.2.0 lane; publish v1.2.0; run_verify v1.2.0
refused "AC6 a tag signed by a key listed only in commit_signers.txt is refused (a tag needs allowed_signers)" v1.2.0

new_repo cs-other
release_branch
cm other "signed by a key listed nowhere, with commit_signers.txt present"
bad_sha=$("${S[@]}" rev-parse HEAD)
cm lane "a lane commit on top"
tip=$("${S[@]}" rev-parse HEAD)
green "$tip"
candidates 1.2.0 "$tip"
tag_signed v1.2.0
publish v1.2.0
run_verify v1.2.0
refused "AC6 a commit signed by a key in neither file is refused though commit_signers.txt exists" "${bad_sha:0:7}"

new_repo cs-unsigned
release_branch
cm none "unsigned, with commit_signers.txt present"
bad_sha=$("${S[@]}" rev-parse HEAD)
cm lane "a lane commit on top"
tip=$("${S[@]}" rev-parse HEAD)
green "$tip"
candidates 1.2.0 "$tip"
tag_signed v1.2.0
publish v1.2.0
run_verify v1.2.0
refused "AC6 an unsigned commit is refused though commit_signers.txt exists" "${bad_sha:0:7}"

new_repo cs-missing
"${S[@]}" rm -q .github/policy/commit_signers.txt
"${S[@]}" -c commit.gpgsign=false commit -q -m "main without commit_signers.txt"
"${S[@]}" push -q origin main
release_branch
cm good "a good commit"
tip=$("${S[@]}" rev-parse HEAD)
green "$tip"
candidates 1.2.0 "$tip"
tag_signed v1.2.0
publish v1.2.0
run_verify v1.2.0
refused "AC6 origin/main without commit_signers.txt is an error" commit_signers.txt

new_repo cs-own-tree; release_branch
printf '%s\n' "rogue namespaces=\"git\" $(pub other)" > "$R/seed/.github/policy/commit_signers.txt"
cm good "the branch's own commit_signers.txt lists the other key"
cm other "signed by the key only the branch's own commit_signers.txt lists"
bad_sha=$("${S[@]}" rev-parse HEAD)
tip=$bad_sha; green "$tip"; candidates 1.2.0 "$tip"; tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
refused "AC6 a commit signed by a key only the tag's own commit_signers.txt lists is refused (origin/main's is read)" \
  "${bad_sha:0:7}"

# main moving on does not matter, and commits already on main are never checked (the unsigned base is one)
standard main-moved
"${S[@]}" checkout -q main
cm none "an unsigned commit that only main has"
"${S[@]}" checkout -q release/v1.2
tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
accepted "AC6 commits on main (even unsigned) and main moving on are not checked"

# ---- AC7: the check runs of the tagged commit ----
checks_case() { # checks_case NAME WORD "check run lines"...
  local name=$1 word=$2; shift 2
  standard "checks-$name"; checkruns "$tip" "$@"; tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
  if [ "$word" = ok ]; then accepted "AC7 $name"; else refused "AC7 $name" "$word"; fi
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
checks_case "a check named like ci (amd64) is not ci (amd64)" "ci (amd64)" \
  "ci (amd64) extra completed success" "ci (arm64) completed success"
checks_case "other checks of the commit do not matter (only the two ci runs are asked for)" ok \
  "ci (amd64) completed success" "ci (arm64) completed success" "candidate completed success" "lint completed failure"
checks_case "candidate is missing" "candidate" "ci (amd64) completed success" "ci (arm64) completed success"
checks_case "candidate is skipped" "candidate" "ci (amd64) completed success" "ci (arm64) completed success" \
  "candidate completed skipped"
checks_case "candidate failed" "candidate" "ci (amd64) completed success" "ci (arm64) completed success" \
  "candidate completed failure"
checks_case "candidate is not completed (in_progress)" "candidate" "ci (amd64) completed success" \
  "ci (arm64) completed success" "candidate in_progress null"

# ---- AC8: the candidates in the private registry ----
cand_case() { # cand_case NAME TAGSUFFIX "ERR text"|absent   (the refusal must name the candidate tag with its suffix)
  local name=$1 suffix=$2 how=$3
  standard "cand-$name"
  local t; t=$(candidate_tag 1.2.0 "$tip")$suffix
  if [ "$how" = absent ]; then rm -f "$FIX/registry/$t"; else printf '%s\n' "$how" > "$FIX/registry/$t"; fi
  tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
  refused "AC8 $name" "$t"
}
cand_case "the production candidate tag is not in the registry" "" absent
cand_case "the fips candidate tag is not in the registry" "-fips" absent
cand_case "the registry refuses the production tag with unauthorized" "" "ERR unauthorized: authentication required"
cand_case "the registry answers the fips tag with a server error" "-fips" \
  "ERR received unexpected HTTP status: 500 Internal Server Error"
cand_case "the registry times out on the production tag" "" "ERR dial tcp: i/o timeout"
cand_case "the registry rate-limits the fips tag" "-fips" "ERR toomanyrequests: too many requests"
# a registry that holds only the 7-hex names is refused as not in the registry, and it is never asked for them
standard cand-seven-hex; t=$(candidate_tag 1.2.0 "$tip"); short=${t:0:${#t}-5}
rm -f "$FIX/registry/$t" "$FIX/registry/$t-fips"
digest_of "$short" > "$FIX/registry/$short"; digest_of "$short-fips" > "$FIX/registry/$short-fips"
tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
refused "AC8 a registry that holds only the 7-hex names" "$t"
asked=n
while read -r line; do case "$line" in *":$short"|*":$short-fips") asked=y ;; esac; done < "$FIX/calls.log"
if [ "$asked" = y ]; then bad "AC8 the registry was asked for the 7-hex name $short"
else ok "AC8 only the 12 lowercase hex names were looked up"; fi

# ---- the release key's own tag is no start: the same refusal as any tag no allowed signer signed ----
standard release-key-tag; tag_signed v1.2.0 rel; publish v1.2.0; run_verify v1.2.0
not_listed "AC4 a tag signed by the release key alone is refused with the line of any unlisted signer" v1.2.0
standard release-key-other-rsa; tag_signed v1.2.0 rel2; publish v1.2.0; run_verify v1.2.0
not_listed "AC4 a tag signed by an RSA key that no file lists is refused the same way" v1.2.0

h64=$(printf 'a%.0s' {1..64})
digest_cases=(
  "uppercase A" "sha256:A${h64:1}" "uppercase B" "sha256:B${h64:1}" "uppercase C" "sha256:C${h64:1}"
  "uppercase D" "sha256:D${h64:1}" "uppercase E" "sha256:E${h64:1}" "uppercase F" "sha256:F${h64:1}"
  "63 hex characters" "sha256:${h64:1}" "65 hex characters" "sha256:${h64}a"
  "a trailing space" "sha256:$h64 " "a leading space" " sha256:$h64"
  "an Arabic-Indic digit in the middle" "sha256:${h64:0:31}"$'\xd9\xa3'"${h64:32}"
  "64 characters with a multi-byte letter" "sha256:${h64:0:63}"$'\xc3\xa9'
  "no sha256: prefix" "$h64" "a sha512: prefix" "sha512:$h64" "an empty value" ""
)
for suffix in "" "-fips"; do
  standard "digest-ok$suffix"
  t=$(candidate_tag 1.2.0 "$tip")$suffix
  printf '%s\n' "sha256:$h64" > "$FIX/registry/$t"
  tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
  accepted "AC8 a candidate$suffix digest of sha256: and 64 lowercase hex is accepted"
  for ((i = 0; i < ${#digest_cases[@]}; i += 2)); do
    standard "digest-bad$suffix-$i"
    t=$(candidate_tag 1.2.0 "$tip")$suffix
    printf '%s\n' "${digest_cases[i + 1]}" > "$FIX/registry/$t"
    tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
    refused "AC8 a candidate$suffix digest with ${digest_cases[i]}" "shows no digest"
  done
done

echo "release-tag-verify: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
