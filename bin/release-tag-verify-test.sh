#!/usr/bin/env bash
# proves: REQ-REL-017-AC3, REQ-REL-017-AC4, REQ-REL-017-AC5, REQ-REL-017-AC6, REQ-REL-017-AC7, REQ-REL-017-AC8
# bin/release-tag-verify.sh TAG: the release's first job checks the owner's tag, its commits and the candidate before anything holding a key starts.
# Every case builds a real throwaway origin (bare) and clone with ssh-signed tags and commits and a gpg-signed commit (a throwaway key stands in for
# GitHub's web-flow key, pinned on origin/main). `gh` and `skopeo` are fakes first on PATH: they answer from fixture files and log their calls, so
# nothing touches the network. Each refusal is proved FOR THE REASON NAMED: exit 1, exactly one stderr line "release-tag-verify: ..." that names the
# problem, and no candidate.json. Needs git, gpg, ssh-keygen, jq.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/release-tag-verify.sh"
work=$(mktemp -d)
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
trap 'for h in "$work"/gpg-*; do gpgconf --homedir "$h" --kill all 2> /dev/null || true; done; rm -rf "$work"' EXIT
pass=0 failn=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }

# ---- keys: ssh signers (good: listed on main; other: listed nowhere on main), gpg keys (webflow: pinned on main; rogue: not) ----
mkdir "$work/keys"
for k in good other lane; do ssh-keygen -q -t ed25519 -N '' -C "$k" -f "$work/keys/$k"; done
pub() { cut -d' ' -f1,2 "$work/keys/$1.pub"; }
for g in webflow rogue; do
  mkdir -m 700 "$work/gpg-$g"
  GNUPGHOME="$work/gpg-$g" gpg --batch --quiet --pinentry-mode loopback --passphrase '' --quick-generate-key "GitHub <$g@example.invalid>" ed25519 sign never 2> /dev/null
done
fpr() { GNUPGHOME="$work/gpg-$1" gpg --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}'; }
GNUPGHOME="$work/gpg-webflow" gpg --armor --export > "$work/webflow.pub.asc"

# ---- fakes on PATH ----
mkdir "$work/fakebin"
cat > "$work/fakebin/gh" <<'EOF'
#!/usr/bin/env bash
# fake gh: only `gh api repos/$GITHUB_REPOSITORY/commits/<sha>/check-runs [flags]`; answers from $FIX/checkruns-<sha>.json, applies --jq/-q with jq
echo "gh $*" >> "$FIX/calls.log"
[ "${1:-}" = api ] || { echo "fake gh: only api is faked: $*" >&2; exit 99; }
shift
path="" jq_expr=""
while [ $# -gt 0 ]; do
  case "$1" in
    --jq|-q) jq_expr=$2; shift 2 ;;
    -H|--header|-X|--method|-f|-F|--field|--raw-field|--cache|--hostname) shift 2 ;;
    -*) shift ;;
    *) path=$1; shift ;;
  esac
done
path=${path%%\?*}
sha=$(sed -n "s#^repos/$GITHUB_REPOSITORY/commits/\([0-9a-f]\{40\}\)/check-runs\$#\1#p" <<< "${path#/}")
[ -n "$sha" ] || { echo "fake gh: unexpected api path: $path" >&2; exit 99; }
f="$FIX/checkruns-$sha.json"
[ -f "$f" ] || f="$FIX/checkruns-none.json"
if [ -n "$jq_expr" ]; then jq -r "$jq_expr" "$f"; else cat "$f"; fi
EOF
cat > "$work/fakebin/skopeo" <<'EOF'
#!/usr/bin/env bash
# fake skopeo: only `skopeo inspect --format '{{.Digest}}' docker://ghcr.io/fosterstack/cache-candidates:<tag>`; $FIX/registry/<tag> holds the digest,
# "ERR text" makes the registry answer with that error, and a missing file is the registry's "not found"
echo "skopeo $*" >> "$FIX/calls.log"
[ "${1:-}" = inspect ] || { echo "fake skopeo: only inspect is faked: $*" >&2; exit 99; }
shift
fmt="" ref=""
while [ $# -gt 0 ]; do
  case "$1" in
    --format) fmt=$2; shift 2 ;;
    docker://*) ref=$1; shift ;;
    *) shift ;;
  esac
done
[ "$fmt" = '{{.Digest}}' ] || { echo "fake skopeo: the format must be {{.Digest}}: $fmt" >&2; exit 99; }
case "$ref" in docker://ghcr.io/fosterstack/cache-candidates:*) tag=${ref##*:} ;; *) echo "fake skopeo: unexpected image: $ref" >&2; exit 99 ;; esac
f="$FIX/registry/$tag"
if [ ! -f "$f" ]; then echo "FATA[0000] reading manifest $tag in ghcr.io/fosterstack/cache-candidates: manifest unknown" >&2; exit 1; fi
if grep -q '^ERR ' "$f"; then sed 's/^ERR //' "$f" >&2; exit 1; fi
cat "$f"
EOF
chmod +x "$work/fakebin/gh" "$work/fakebin/skopeo"

# ---- one throwaway repository per case ----
# new_repo NAME: bare origin, a seed clone with main (the pinned signers and web-flow key, VERSION 1.1.0), R is the case's folder, cwd of the seed is main
new_repo() {
  R="$work/$1"; mkdir -p "$R/fx/registry"; FIX="$R/fx"; export FIX
  git init -q --bare -b main "$R/origin.git"
  git init -q -b main "$R/seed"
  S=(git -C "$R/seed")
  mkdir -p "$R/seed/.github/policy"
  printf '%s\n' "owner namespaces=\"git\" $(pub good)" > "$R/seed/.github/policy/allowed_signers"
  printf '%s\n' "lane namespaces=\"git\" $(pub lane)" > "$R/seed/.github/policy/commit_signers.txt"
  cp "$work/webflow.pub.asc" "$R/seed/.github/policy/github-web-flow.gpg"
  echo 1.1.0 > "$R/seed/VERSION"
  "${S[@]}" add -A; "${S[@]}" -c commit.gpgsign=false commit -q -m "main base (unsigned: reachable from main, never checked)"
  "${S[@]}" remote add origin "$R/origin.git"
  "${S[@]}" push -q origin main
}
# cm SIGNER MESSAGE: one commit on the seed's current branch. SIGNER: good | other | lane (ssh; lane is listed only in commit_signers.txt) | webflow | rogue (gpg) | none
cm() {
  local who=$1 msg=$2 cfg=(-c commit.gpgsign=false)
  echo "$msg" >> "$R/seed/work.txt"; "${S[@]}" add -A
  case "$who" in
    good|other|lane) cfg=(-c gpg.format=ssh -c "user.signingkey=$work/keys/$who" -c commit.gpgsign=true) ;;
    webflow|rogue) cfg=(-c gpg.format=openpgp -c "user.signingkey=$(fpr "$who")" -c commit.gpgsign=true) ;;
  esac
  case "$who" in
    webflow|rogue) GNUPGHOME="$work/gpg-$who" "${S[@]}" "${cfg[@]}" commit -q -m "$msg" ;;
    *) "${S[@]}" "${cfg[@]}" commit -q -m "$msg" ;;
  esac
}
# release_branch: branch release/v1.2 from main with a signed commit that sets VERSION 1.2.0
release_branch() {
  "${S[@]}" checkout -q -b release/v1.2
  echo 1.2.0 > "$R/seed/VERSION"; cm good "release 1.2.0"
}
# tag_signed NAME [KEY]: annotated tag signed with an ssh key (default good) on the seed's HEAD
tag_signed() { "${S[@]}" -c gpg.format=ssh -c "user.signingkey=$work/keys/${2:-good}" tag -s -m "release $1" "$1"; }
# tamper REV: the commit REV with its message changed after it was signed, written as a new commit object (the signature no longer matches); prints its id
tamper() { "${S[@]}" cat-file commit "$1" | sed '$ s/$/ (changed after signing)/' | "${S[@]}" hash-object -t commit -w --stdin; }
# fixtures for a commit: both CI check runs green and both candidate tags present (digests are derived from the tag so each differs)
digest_of() { printf 'sha256:%s\n' "$(printf '%s' "$1" | sha256sum | cut -d' ' -f1)"; }
checkruns() { # checkruns SHA "name status conclusion"...
  local sha=$1; shift
  printf '%s\n' "$@" | jq -R -s '{check_runs: [split("\n")[] | select(length>0) | split(" ") | {name: (.[0:-2] | join(" ")), status: .[-2], conclusion: (if .[-1]=="null" then null else .[-1] end)}]} | .total_count=(.check_runs|length)' > "$FIX/checkruns-$sha.json"
}
green() { checkruns "$1" "ci (amd64) completed success" "ci (arm64) completed success" "lint completed success"; }
candidate_tag() { echo "$1-g${2:0:12}"; }
candidates() { # candidates VERSION SHA: both candidate tags in the private registry
  local t; t=$(candidate_tag "$1" "$2")
  digest_of "$t" > "$FIX/registry/$t"; digest_of "$t-fips" > "$FIX/registry/$t-fips"
}
# publish: push everything and clone it fresh, as the workflow's checkout with tags and remote branches does; the clone's working tree is the TAG's tree
publish() { # publish TAGNAME_TO_CHECK_OUT
  "${S[@]}" push -q origin --all; "${S[@]}" push -q origin --tags
  git clone -q "$R/origin.git" "$R/clone"
  git -C "$R/clone" checkout -q --detach "refs/tags/$1" 2> /dev/null || true
}
# run_verify TAG: runs the script in the clone with the fakes first on PATH; rc, $R/err, $R/out
run_verify() {
  rc=0
  ( cd "$R/clone" && PATH="$work/fakebin:$PATH" GITHUB_REPOSITORY=fosterstack/cache GH_TOKEN=test-token-not-real GITHUB_SHA=ffffffffffffffffffffffffffffffffffffffff \
      bash "$script" "$1" ) > "$R/out" 2> "$R/err" || rc=$?
}
# accepted NAME: exit 0 and a candidate.json
accepted() {
  if [ "$rc" = 0 ] && [ -f "$R/clone/candidate.json" ]; then ok "$1"; else bad "$1: rc=$rc, wanted acceptance; stderr: $(head -c 300 "$R/err" 2> /dev/null)"; fi
}
# refused NAME WORD...: exit 1, exactly one stderr line starting "release-tag-verify: " that holds every WORD, and no candidate.json
refused() {
  local name=$1; shift
  local lines; lines=$(wc -l < "$R/err")
  local w
  if [ "$rc" != 1 ]; then bad "$name: exit $rc, wanted 1 (stderr: $(head -c 200 "$R/err"))"; return; fi
  if [ -e "$R/clone/candidate.json" ]; then bad "$name: candidate.json was written on a refusal"; return; fi
  if [ "$lines" != 1 ] || ! head -1 "$R/err" | grep -q '^release-tag-verify: '; then bad "$name: stderr is not the one line 'release-tag-verify: ...': $(head -c 300 "$R/err")"; return; fi
  for w in "$@"; do
    if ! head -1 "$R/err" | grep -qiF -- "$w"; then bad "$name: refused, but the line does not name '$w': $(head -1 "$R/err")"; return; fi
  done
  ok "$name -> refused naming $*"
}
had_call() { grep -qF -- "$1" "$FIX/calls.log" 2> /dev/null; }

# a release branch with two signed commits on top of main: the owner's ssh key, then GitHub's web-flow key
standard() { # standard NAME: leaves the seed on release/v1.2 at its tip, tagged v1.2.0, everything green; the tag is not yet pushed
  new_repo "$1"
  release_branch
  cm webflow "second commit, made by GitHub's web-flow"
  tip=$("${S[@]}" rev-parse HEAD)
  green "$tip"; candidates 1.2.0 "$tip"
}

# ---- AC3: everything as release needs it ----
standard accept; tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
accepted "AC3 a signed tag on the tip of release/v1.2, signed commits, green checks, both candidates"
want=$(jq -S -n --arg c "$tip" --arg p "$(digest_of "$(candidate_tag 1.2.0 "$tip")")" --arg f "$(digest_of "$(candidate_tag 1.2.0 "$tip")-fips")" \
  '{tag: "v1.2.0", commit: $c, version: "1.2.0", production: $p, fips: $f}')
if [ "$(jq -S . "$R/clone/candidate.json" 2> /dev/null)" = "$want" ]; then ok "AC3 candidate.json holds exactly the tag, the commit, the version and the two digests"; else bad "AC3 candidate.json is not what the notes define: $(cat "$R/clone/candidate.json" 2> /dev/null)"; fi
if had_call "repos/fosterstack/cache/commits/$tip/check-runs"; then ok "AC3 the check runs asked for are the tagged commit's"; else bad "AC3 gh was not asked for the check runs of $tip: $(cat "$FIX/calls.log")"; fi
if grep -q "docker://ghcr.io/fosterstack/cache-candidates:$(candidate_tag 1.2.0 "$tip")\$" "$FIX/calls.log" && had_call "docker://ghcr.io/fosterstack/cache-candidates:$(candidate_tag 1.2.0 "$tip")-fips"; then ok "AC3 the registry was asked for x.y.z-g<12 hex> and x.y.z-g<12 hex>-fips"; else bad "AC3 skopeo was not asked for the two candidate tags: $(cat "$FIX/calls.log")"; fi

# the signers and the web-flow key come from origin/main, never from the tag's tree: a release branch that empties or replaces both files is still accepted
new_repo own-tree
release_branch
: > "$R/seed/.github/policy/allowed_signers"; cp "$work/keys/other.pub" "$R/seed/.github/policy/github-web-flow.gpg"
cm good "the tag's own tree lists no signer and carries another web-flow key"
cm webflow "web-flow commit, verified with main's pinned key"
tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.2.0 "$tip"; tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
accepted "AC4 the signers and the web-flow key are read from origin/main, not from the tag's own tree"

# ---- AC4: the tag ----
standard lightweight; "${S[@]}" tag v1.2.0; publish v1.2.0; run_verify v1.2.0
refused "AC4 a lightweight tag" v1.2.0

standard unsigned-annotated; "${S[@]}" -c tag.gpgsign=false tag -a -m "release" v1.2.0; publish v1.2.0; run_verify v1.2.0
refused "AC4 an annotated tag with no signature" v1.2.0

standard not-allowed; tag_signed v1.2.0 other; publish v1.2.0; run_verify v1.2.0
refused "AC4 a tag signed by a key origin/main's allowed_signers does not list" v1.2.0

new_repo tree-lists-it   # the tagged commit adds the rogue key to allowed_signers in its OWN tree and the tag is signed with it
release_branch
printf '%s\n' "owner namespaces=\"git\" $(pub good)" "rogue namespaces=\"git\" $(pub other)" > "$R/seed/.github/policy/allowed_signers"
cm good "adds the rogue key to the tree's signer list"
tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.2.0 "$tip"; tag_signed v1.2.0 other; publish v1.2.0; run_verify v1.2.0
refused "AC4 a tag signed by a key only the tag's own tree lists" v1.2.0

for bad_name in v1.2 1.2.0 v1.2.0-rc.1 v1.2.0.1 v1.2.0x; do
  standard "name-$bad_name"; tag_signed "$bad_name"; publish "$bad_name"; run_verify "$bad_name"
  refused "AC4 a tag named $bad_name is not vX.Y.Z" "$bad_name"
done

# ---- AC5: the branch and the version ----
standard later-commit; tag_signed v1.2.0
cm good "a later commit on the release branch"; later=$("${S[@]}" rev-parse HEAD); green "$later"; candidates 1.2.0 "$later"
publish v1.2.0; run_verify v1.2.0
refused "AC5 a later commit exists on origin/release/v1.2" release/v1.2

standard no-branch; "${S[@]}" checkout -q -b elsewhere; tag_signed v1.2.0; "${S[@]}" push -q origin elsewhere
"${S[@]}" push -q origin --tags; git clone -q "$R/origin.git" "$R/clone"
git -C "$R/clone" checkout -q --detach refs/tags/v1.2.0; run_verify v1.2.0
refused "AC5 origin/release/v1.2 does not exist" release/v1.2

standard other-line   # a tag of line 1.3 on the tip of release/v1.2: the branch release/v1.3 does not exist
printf '1.3.0\n' > "$R/seed/VERSION"; cm good "VERSION says 1.3.0"; tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.3.0 "$tip"
tag_signed v1.3.0; publish v1.3.0; run_verify v1.3.0
refused "AC5 the tag's line has no release branch (v1.3.0, only release/v1.2)" release/v1.3

standard version-differs; tag_signed v1.2.1; publish v1.2.1; run_verify v1.2.1   # the tag says 1.2.1, VERSION at the commit says 1.2.0
refused "AC5 the tag's version differs from VERSION at the tagged commit" version

# ---- AC6: the commits between main and the tag ----
for who in none other rogue; do
  new_repo "bad-first-$who"; release_branch
  cm "$who" "the offending commit ($who)"; bad_sha=$("${S[@]}" rev-parse HEAD)
  cm good "a good commit on top"; cm webflow "another good commit on top"
  tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.2.0 "$tip"; tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
  case "$who" in none) what="unsigned" ;; other) what="signed by an ssh key main does not list" ;; rogue) what="signed with a gpg key that is not the pinned web-flow key" ;; esac
  refused "AC6 a commit in the middle of the range is $what" "${bad_sha:0:7}"
done

new_repo bad-tip; release_branch; cm none "the tagged commit itself is unsigned"
tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.2.0 "$tip"; tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
refused "AC6 the tagged commit itself is unsigned" "${tip:0:7}"

for who in good webflow; do
  new_repo "tampered-$who"; release_branch
  cm "$who" "signed, then changed"; orig=$("${S[@]}" rev-parse HEAD); t=$(tamper "$orig"); "${S[@]}" reset -q --hard "$t"
  cm good "a good commit on top"
  tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.2.0 "$tip"; tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
  refused "AC6 a commit by an allowed signer ($who) whose signature does not verify" "${t:0:7}"
done

# ---- AC6: commit_signers.txt (commits only; both lists are read from origin/main) ----
new_repo lane-commit; release_branch; cm lane "a commit signed by the lane key, listed only in commit_signers.txt"
cm webflow "web-flow commit on top"; tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.2.0 "$tip"; tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
accepted "AC6 a commit signed by a key listed only in commit_signers.txt is accepted"

standard lane-tag; tag_signed v1.2.0 lane; publish v1.2.0; run_verify v1.2.0
refused "AC6 a tag signed by a key listed only in commit_signers.txt is refused (allowed_signers alone checks a tag)" v1.2.0

new_repo cs-other; release_branch; cm other "signed by a key listed nowhere, with commit_signers.txt present"; bad_sha=$("${S[@]}" rev-parse HEAD)
cm lane "a lane commit on top"; tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.2.0 "$tip"; tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
refused "AC6 a commit signed by a key listed in neither file is refused though commit_signers.txt exists" "${bad_sha:0:7}"

new_repo cs-unsigned; release_branch; cm none "unsigned, with commit_signers.txt present"; bad_sha=$("${S[@]}" rev-parse HEAD)
cm lane "a lane commit on top"; tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.2.0 "$tip"; tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
refused "AC6 an unsigned commit is refused though commit_signers.txt exists" "${bad_sha:0:7}"

new_repo cs-missing; "${S[@]}" rm -q .github/policy/commit_signers.txt; "${S[@]}" -c commit.gpgsign=false commit -q -m "main without commit_signers.txt"; "${S[@]}" push -q origin main
release_branch; cm good "a good commit"; tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.2.0 "$tip"; tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
refused "AC6 origin/main without commit_signers.txt is an error" commit_signers.txt

new_repo cs-own-tree; release_branch
printf '%s\n' "rogue namespaces=\"git\" $(pub other)" > "$R/seed/.github/policy/commit_signers.txt"
cm good "the branch's own commit_signers.txt lists the other key"; cm other "signed by the key only the branch's own commit_signers.txt lists"; bad_sha=$("${S[@]}" rev-parse HEAD)
tip=$bad_sha; green "$tip"; candidates 1.2.0 "$tip"; tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
refused "AC6 a commit signed by a key only the tag's own tree's commit_signers.txt lists is refused (read from origin/main)" "${bad_sha:0:7}"

# main moving on does not matter, and commits already on main are never checked (the unsigned base is one)
standard main-moved; "${S[@]}" checkout -q main; cm none "an unsigned commit that only main has"; "${S[@]}" checkout -q release/v1.2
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
checks_case "ci (amd64) is not completed (in_progress)" "ci (amd64)" "ci (amd64) in_progress null" "ci (arm64) completed success"
checks_case "ci (arm64) is not completed (queued)" "ci (arm64)" "ci (amd64) completed success" "ci (arm64) queued null"
checks_case "ci (amd64) failed" "ci (amd64)" "ci (amd64) completed failure" "ci (arm64) completed success"
checks_case "ci (arm64) was cancelled" "ci (arm64)" "ci (amd64) completed success" "ci (arm64) completed cancelled"
checks_case "ci (arm64) was skipped" "ci (arm64)" "ci (amd64) completed success" "ci (arm64) completed skipped"
checks_case "a check named like ci (amd64) is not ci (amd64)" "ci (amd64)" "ci (amd64) extra completed success" "ci (arm64) completed success"
checks_case "other checks of the commit do not matter (only the two ci runs are asked for)" ok "ci (amd64) completed success" "ci (arm64) completed success" "lint completed failure"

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
cand_case "the registry answers the fips tag with a server error" "-fips" "ERR received unexpected HTTP status: 500 Internal Server Error"
cand_case "the registry times out on the production tag" "" "ERR dial tcp: i/o timeout"
cand_case "the registry rate-limits the fips tag" "-fips" "ERR toomanyrequests: too many requests"
# the names are 12 lowercase hex: a registry that holds only the 7-hex names is refused; names in uppercase hex are never looked up
short_case() { # short_case NAME TRANSFORM: the registry holds the two candidates under another spelling only
  local name=$1 tr=$2
  standard "cand-$name"
  local t; t=$(candidate_tag 1.2.0 "$tip")
  rm -f "$FIX/registry/$t" "$FIX/registry/$t-fips"
  local alt; alt=$(candidate_tag 1.2.0 "$tip" | eval "$tr")
  digest_of "$alt" > "$FIX/registry/$alt"; digest_of "$alt-fips" > "$FIX/registry/$alt-fips"
  tag_signed v1.2.0; publish v1.2.0; run_verify v1.2.0
  refused "AC8 $name" "$t" "is not in"
  if grep -q ":$alt\$" "$FIX/calls.log" || grep -q ":$alt-fips\$" "$FIX/calls.log"; then bad "AC8 $name: the registry was asked for $alt"; else ok "AC8 $name: only the 12 lowercase hex names were looked up"; fi
}
short_case "a registry that holds only the 7-hex names is refused as not in the registry" 'sed -E "s/-g(.{7}).*/-g\\1/"'
short_case "a registry that holds only uppercase-hex names is refused as not in the registry" 'sed -E "s/-g(.*)/-g\\U\\1/"'

echo "release-tag-verify: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
