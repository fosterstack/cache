#!/usr/bin/env bash
# proves: REQ-REL-018-AC4, REQ-REL-018-AC5, REQ-REL-018-AC6, REQ-REL-018-AC7, REQ-REL-018-AC8, REQ-REL-018-AC10, REQ-REL-018-AC13
# The hotfix start of Release (REQ-REL-018): bin/release-tag-verify.sh --hotfix hotfix/NAME checks a hotfix branch before anything that holds a key starts and writes the tag request
# (AC4-AC6, and AC13: a tag an earlier failed run left is no obstacle, a published release or a run still going is); bin/release-tag-verify.sh vX.Y.Z accepts a tag signed by the RELEASE key only on the tip of a hotfix branch that passes the same checks, and still accepts the owner's key only
# on the tip of release/vX.Y (AC7), and on the release-key path alone writes ./hotfix, the branch name, for the merge job (AC10); bin/tag-sign-prepare.sh takes the commit from tag-request/commit, not from GITHUB_SHA (AC8).
# Every case builds a real throwaway origin (bare) and clone with ssh-signed tags and commits and a gpg-signed commit (a throwaway key stands in for GitHub's web-flow key, pinned on
# origin/main). `gh` and `skopeo` are fakes first on PATH (as in bin/release-tag-verify-test.sh): they answer from fixture files and log their calls, nothing touches the network.
# The owner's tag key is `good` (listed in origin/main:.github/policy/allowed_signers, which also signs the commits). The release key is `rel`, listed in
# origin/main:.github/policy/release_tag_signer as one line `PRINCIPAL ssh-rsa KEY` (an RSA key, as the interface notes say; the KMS key is RSA).
# Each refusal is proved FOR THE REASON NAMED: exit 1, exactly one stderr line "release-tag-verify: ...", that names the problem (any of the words listed for the case, so the wording stays the
# script's), and neither candidate.json nor the directory tag-request. Needs git, gpg, ssh-keygen, jq, python3.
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

# ---- keys: ssh tag/commit signers (good: the owner, listed in allowed_signers; other: listed nowhere on main; rel: the release key, listed in release_tag_signer; rel2: another RSA key),
#      gpg keys (webflow: pinned on main; rogue: not) ----
mkdir "$work/keys"
for k in good other lane; do ssh-keygen -q -t ed25519 -N '' -C "$k" -f "$work/keys/$k"; done
for k in rel rel2; do ssh-keygen -q -t rsa -b 3072 -N '' -C "$k" -f "$work/keys/$k"; done
pub() { cut -d' ' -f1,2 "$work/keys/$1.pub"; }
for g in webflow rogue; do
  mkdir -m 700 "$work/gpg-$g"
  GNUPGHOME="$work/gpg-$g" gpg --batch --quiet --pinentry-mode loopback --passphrase '' --quick-generate-key "GitHub <$g@example.invalid>" ed25519 sign never 2> /dev/null
done
fpr() { GNUPGHOME="$work/gpg-$1" gpg --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}'; }
GNUPGHOME="$work/gpg-webflow" gpg --armor --export > "$work/webflow.pub.asc"

# ---- fakes on PATH (the same two as bin/release-tag-verify-test.sh) ----
mkdir "$work/fakebin"
cat > "$work/fakebin/gh" <<'EOF'
#!/usr/bin/env bash
# fake gh: `gh api repos/$GITHUB_REPOSITORY/commits/<sha>/check-runs [flags]` answers from $FIX/checkruns-<sha>.json, applies --jq/-q with jq;
# `gh api repos/$GITHUB_REPOSITORY/releases/tags/<tag>` exits 0 when $FIX/published-<tag> exists, else 1 with real gh's `gh: Not Found (HTTP 404)` on stderr; $FIX/lookup-502 (HTTP 502) or $FIX/lookup-net (no HTTP status) make every lookup fail that way;
# `gh api "repos/$GITHUB_REPOSITORY/actions/runs?branch=<tag>&per_page=100"` prints $FIX/runs-<tag>.json, else {"workflow_runs":[]}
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
raw=${path#/}
path=${path%%\?*}
case "$raw" in
  "repos/$GITHUB_REPOSITORY/releases/tags/"*)
    [ -f "$FIX/lookup-502" ] && { echo "gh: Bad Gateway (HTTP 502)" >&2; exit 1; }
    [ -f "$FIX/lookup-net" ] && { echo 'error connecting to api.github.com' >&2; exit 1; }
    [ -f "$FIX/published-${raw##*/}" ] && { echo '{"tag_name": "published"}'; exit 0; }
    echo '{"message": "Not Found"}'; echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;;
  "repos/$GITHUB_REPOSITORY/actions/runs?branch="*"&per_page=100")
    t=${raw#*branch=}; t=${t%%&*}
    f="$FIX/runs-$t.json"; [ -f "$f" ] || { f="$FIX/runs-none.json"; echo '{"workflow_runs": []}' > "$f"; }
    if [ -n "$jq_expr" ]; then jq -r "$jq_expr" "$f"; else cat "$f"; fi
    exit 0 ;;
esac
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
# new_repo NAME [MAINVERSION]: bare origin, a seed clone with main (the pinned signers, the release signer, the web-flow key, VERSION MAINVERSION, default 1.1.0); R is the case's folder
new_repo() {
  R="$work/$1"; mkdir -p "$R/fx/registry"; FIX="$R/fx"; export FIX
  echo '{"check_runs": [], "total_count": 0}' > "$FIX/checkruns-none.json"
  git init -q --bare -b main "$R/origin.git"
  git init -q -b main "$R/seed"
  S=(git -C "$R/seed")
  mkdir -p "$R/seed/.github/policy"
  printf '%s\n' "owner namespaces=\"git\" $(pub good)" > "$R/seed/.github/policy/allowed_signers"
  printf '%s\n' "release@fosterstack $(pub rel)" > "$R/seed/.github/policy/release_tag_signer"
  printf '%s\n' "lane namespaces=\"git\" $(pub lane)" > "$R/seed/.github/policy/commit_signers.txt"
  cp "$work/webflow.pub.asc" "$R/seed/.github/policy/github-web-flow.gpg"
  echo "${2:-1.1.0}" > "$R/seed/VERSION"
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
# tag_signed NAME [KEY]: annotated tag signed with an ssh key (default rel, the release key) on the seed's HEAD
tag_signed() { "${S[@]}" -c gpg.format=ssh -c "user.signingkey=$work/keys/${2:-rel}" tag -s -m "release $1" "$1"; }
# tamper REV: the commit REV with its message changed after it was signed, written as a new commit object (the signature no longer matches); prints its id
tamper() { "${S[@]}" cat-file commit "$1" | sed '$ s/$/ (changed after signing)/' | "${S[@]}" hash-object -t commit -w --stdin; }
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
# publish: push everything and clone it fresh, as the workflow's checkout with tags and remote branches does (the clone is on main)
publish() {
  "${S[@]}" push -q origin --all; "${S[@]}" push -q origin --tags
  git clone -q "$R/origin.git" "$R/clone"
}
# hot_standard NAME [MAINVERSION [HOTFIXVERSION]]: main, and branch hotfix/fix-a from main's tip with two signed commits (the owner's ssh key, then GitHub's web-flow key), the first
# raising VERSION by one patch (default 1.1.0 -> 1.1.1); both CI runs green and both candidates present on its tip. Leaves the seed on the branch at its tip, nothing pushed yet.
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
# run_hotfix ARG...: `release-tag-verify.sh ARG...` in the clone with the fakes first on PATH; rc, $R/err, $R/out. Starts with no candidate.json and no tag-request in the clone.
run_hotfix() {
  rc=0; rm -rf "$R/clone/candidate.json" "$R/clone/tag-request" "$R/clone/hotfix"
  t0=$(date +%s)
  ( cd "$R/clone" && PATH="$work/fakebin:$PATH" GITHUB_REPOSITORY=fosterstack/cache GH_TOKEN=test-token-not-real GITHUB_SHA=ffffffffffffffffffffffffffffffffffffffff \
      bash "$script" "$@" ) > "$R/out" 2> "$R/err" || rc=$?
  t1=$(date +%s)
}
had_call() { grep -qF -- "$1" "$FIX/calls.log" 2> /dev/null; }
# refused NAME WORD|WORD...: exit 1, exactly one stderr line starting "release-tag-verify: " that holds at least one of the words (case-insensitive), and neither candidate.json nor tag-request
refused() {
  local name=$1 words=${2:-} w hit=n
  local lines; lines=$(wc -l < "$R/err")
  if [ "$rc" != 1 ]; then bad "$name: exit $rc, wanted 1 (stderr: $(head -c 200 "$R/err"))"; return; fi
  if [ -e "$R/clone/candidate.json" ]; then bad "$name: candidate.json was written on a refusal"; return; fi
  if [ -e "$R/clone/tag-request" ]; then bad "$name: tag-request was written on a refusal"; return; fi
  if [ -e "$R/clone/hotfix" ]; then bad "$name: ./hotfix was written on a refusal"; return; fi
  if [ "$lines" != 1 ] || ! head -1 "$R/err" | grep -q '^release-tag-verify: '; then bad "$name: stderr is not the one line 'release-tag-verify: ...': $(head -c 300 "$R/err")"; return; fi
  if [ -n "$words" ]; then
    local IFS='|'
    for w in $words; do if head -1 "$R/err" | grep -qiF -- "$w"; then hit=y; fi; done
    if [ "$hit" = n ]; then bad "$name: refused, but the line names none of '$words': $(head -1 "$R/err")"; return; fi
  fi
  ok "$name -> refused naming ${words:-the problem}"
}
accepted_candidate() { # accepted_candidate NAME TAG VERSION COMMIT: exit 0 and the candidate.json of the notes
  local name=$1 want
  if [ "$rc" != 0 ] || [ ! -f "$R/clone/candidate.json" ]; then bad "$name: rc=$rc, wanted acceptance; stderr: $(head -c 300 "$R/err" 2> /dev/null)"; return; fi
  want=$(jq -S -n --arg t "$2" --arg v "$3" --arg c "$4" --arg p "$(digest_of "$(candidate_tag "$3" "$4")")" --arg f "$(digest_of "$(candidate_tag "$3" "$4")-fips")" \
    '{tag: $t, commit: $c, version: $v, production: $p, fips: $f}')
  if [ "$(jq -S . "$R/clone/candidate.json" 2> /dev/null)" = "$want" ]; then ok "$name -> exit 0, candidate.json holds the tag, the commit, the version and the two digests"; else bad "$name: candidate.json is not what the notes define: $(cat "$R/clone/candidate.json" 2> /dev/null)"; fi
}

# ======================= AC4: a hotfix branch as release needs it =======================
hot_standard accept; publish; run_hotfix --hotfix hotfix/fix-a
accepted_candidate "AC4 a good hotfix branch (main's tip inside it, VERSION one patch above, signed commits, green checks, both candidates)" v1.1.1 1.1.1 "$tip"
treq="$R/clone/tag-request"
if [ -d "$treq" ] && [ "$(ls "$treq" | tr '\n' ' ')" = "commit notes.md tag time " ]; then ok "AC4 tag-request holds exactly the files commit, notes.md, tag and time"; else bad "AC4 tag-request is not exactly commit, notes.md, tag, time: $(ls "$treq" 2>&1 | tr '\n' ' ')"; fi
if [ "$(cat "$treq/tag" 2> /dev/null; echo x)" = "v1.1.1x" ]; then ok "AC4 tag-request/tag is v1.1.1 with no newline"; else bad "AC4 tag-request/tag is not 'v1.1.1' without a newline: $(od -c "$treq/tag" 2>&1 | head -2)"; fi
if [ "$(cat "$treq/commit" 2> /dev/null; echo x)" = "${tip}x" ]; then ok "AC4 tag-request/commit is the 40 hex of the branch tip with no newline"; else bad "AC4 tag-request/commit is not the tip without a newline: $(od -c "$treq/commit" 2>&1 | head -3)"; fi
tm=$(cat "$treq/time" 2> /dev/null || true)
if [[ "$tm" =~ ^[0-9]+$ ]] && [ "$tm" -ge "$t0" ] && [ "$tm" -le "$((t1 + 1))" ]; then ok "AC4 tag-request/time is epoch seconds from the clock, with no newline"; else bad "AC4 tag-request/time is not epoch seconds in [$t0,$t1]: '$(od -c "$treq/time" 2>&1 | head -2)'"; fi
if [ "$(cat "$treq/notes.md" 2> /dev/null | od -An -c | tr -s ' ')" = "$(printf 'Patch release v1.1.1\n' | od -An -c | tr -s ' ')" ]; then ok "AC4 tag-request/notes.md is 'Patch release v1.1.1' and one newline"; else bad "AC4 tag-request/notes.md is not 'Patch release v1.1.1\\n': $(od -c "$treq/notes.md" 2>&1 | head -3)"; fi
if had_call "repos/fosterstack/cache/commits/$tip/check-runs"; then ok "AC4 the check runs asked for are the branch tip's"; else bad "AC4 gh was not asked for the check runs of $tip: $(cat "$FIX/calls.log")"; fi
if grep -q "docker://ghcr.io/fosterstack/cache-candidates:$(candidate_tag 1.1.1 "$tip")\$" "$FIX/calls.log" && had_call "docker://ghcr.io/fosterstack/cache-candidates:$(candidate_tag 1.1.1 "$tip")-fips"; then ok "AC4 the registry was asked for 1.1.1-g<12 hex> and 1.1.1-g<12 hex>-fips"; else bad "AC4 skopeo was not asked for the two candidate tags: $(cat "$FIX/calls.log")"; fi
if [ "$(git -C "$R/origin.git" tag -l | wc -l)" = 0 ] && [ -z "$(git -C "$R/clone" tag -l)" ]; then ok "AC4 the check makes no tag"; else bad "AC4 a tag exists after the hotfix check"; fi

hot_standard accept-ten 1.1.9; publish; run_hotfix --hotfix hotfix/fix-a
accepted_candidate "AC4 a patch number is compared as a number: 1.1.9 -> 1.1.10" v1.1.10 1.1.10 "$tip"

hot_standard accept-one-commit; "${S[@]}" reset -q --hard main; echo 1.1.1 > "$R/seed/VERSION"; cm webflow "one commit only, by the web-flow key"
tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"; publish; run_hotfix --hotfix hotfix/fix-a
accepted_candidate "AC4 a hotfix branch of one web-flow commit" v1.1.1 1.1.1 "$tip"

hot_standard accept-unsigned-base; publish; run_hotfix --hotfix hotfix/fix-a
# a hotfix's commits since main are the ones checked: the unsigned base is main's and never is
accepted_candidate "AC4 commits reachable from main (the unsigned base) are not checked" v1.1.1 1.1.1 "$tip"

# the signers and the web-flow key come from origin/main, never from the branch's own tree
hot_standard own-tree-signers; "${S[@]}" reset -q --hard main
echo 1.1.1 > "$R/seed/VERSION"; : > "$R/seed/.github/policy/allowed_signers"; cp "$work/keys/other.pub" "$R/seed/.github/policy/github-web-flow.gpg"
cm good "the branch's own tree lists no signer and carries another web-flow key"; cm webflow "web-flow commit, verified with main's pinned key"
tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"; publish; run_hotfix --hotfix hotfix/fix-a
accepted_candidate "AC4 the signers and the web-flow key are read from origin/main, not from the branch's own tree" v1.1.1 1.1.1 "$tip"

# ======================= AC5: the branch name, main's tip, VERSION, the tag =======================
# names that are not hotfix/NAME: the branch exists where git allows its name, and is otherwise as good as a hotfix branch
name_case() { # name_case NAME ARG [WORDS]
  hot_standard "name-$1"
  "${S[@]}" branch release/v1.2 hotfix/fix-a; "${S[@]}" branch feature/x hotfix/fix-a; "${S[@]}" branch hotfix/a/b hotfix/fix-a; "${S[@]}" branch -f hotfix-fix hotfix/fix-a; "${S[@]}" branch hotfix/-lead hotfix/fix-a 2> /dev/null || true
  publish; run_hotfix --hotfix "$2"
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
hot_standard no-name; publish; run_hotfix --hotfix
refused "AC5 --hotfix with no branch name" "hotfix|name|branch"
hot_standard no-flag-value; publish; run_hotfix --hotfix --hotfix
refused "AC5 --hotfix followed by another flag" "hotfix|name|branch"

hot_standard no-such-branch; publish; run_hotfix --hotfix hotfix/does-not-exist
refused "AC5 the branch hotfix/does-not-exist does not exist" "hotfix/does-not-exist"

# main's tip must be inside the branch
hot_standard main-moved; "${S[@]}" checkout -q main; echo "main moves on" > "$R/seed/m.txt"; "${S[@]}" add -A; "${S[@]}" -c commit.gpgsign=false commit -q -m "main moves after the hotfix was made"
"${S[@]}" checkout -q hotfix/fix-a; publish; run_hotfix --hotfix hotfix/fix-a
refused "AC5 main has a commit the hotfix branch does not hold" "main|tip|behind|base|contain"
hot_standard not-from-main; "${S[@]}" checkout -q --orphan unrelated; "${S[@]}" rm -rfq . 2> /dev/null || true; mkdir -p "$R/seed/.github/policy"
printf '%s\n' "owner namespaces=\"git\" $(pub good)" > "$R/seed/.github/policy/allowed_signers"; echo 1.1.1 > "$R/seed/VERSION"; cm good "an unrelated root commit"
"${S[@]}" branch -M hotfix/orphan; tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"; publish; run_hotfix --hotfix hotfix/orphan
refused "AC5 a branch that shares no history with main" "main|tip|base|contain"

version_case() { # version_case NAME VERSION_TEXT [MAINVERSION]: a hotfix branch whose tip commit sets VERSION to the text
  hot_standard "version-$1" "${3:-1.1.0}"
  printf '%s\n' "$2" > "$R/seed/VERSION"; cm good "VERSION $1"; tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates "${2%%$'\n'*}" "$tip"
  publish; run_hotfix --hotfix hotfix/fix-a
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
hot_standard version-main-not-plain 1.1.x 1.1.1; publish; run_hotfix --hotfix hotfix/fix-a
refused "AC5 main's own VERSION is not plain x.y.z" "version"

# AC13: a tag that exists is refused only when a release of it is published or a run of it is going; a tag an earlier failed run left (and its draft release) is replaced
runs_json() { # runs_json TAG STATUS...: the fixture of the runs of that tag
  local t=$1; shift
  printf '%s\n' "$@" | jq -R -s '{workflow_runs: [split("\n")[] | select(length>0) | {status: ., name: "Release"}]}' > "$FIX/runs-$t.json"
}
hot_standard tag-exists; "${S[@]}" tag -a -m "an earlier tag of the same name" v1.1.1 main; publish; run_hotfix --hotfix hotfix/fix-a
accepted_candidate "AC13 the tag v1.1.1 stands (on another commit), no release, no run: the start goes on" v1.1.1 1.1.1 "$tip"
hot_standard tag-exists-same; "${S[@]}" -c gpg.format=ssh -c "user.signingkey=$work/keys/rel" tag -s -m "already cut" v1.1.1 hotfix/fix-a; publish; run_hotfix --hotfix hotfix/fix-a
accepted_candidate "AC13 the tag v1.1.1 stands on this very tip, an earlier run failed: started again" v1.1.1 1.1.1 "$tip"
if had_call "releases/tags/v1.1.1"; then ok "AC13 the published releases were asked about the stale tag"; else bad "AC13 gh was not asked for releases/tags/v1.1.1: $(cat "$FIX/calls.log")"; fi
if had_call "actions/runs?branch=v1.1.1&per_page=100"; then ok "AC13 the runs of the tag were asked for"; else bad "AC13 gh was not asked for actions/runs?branch=v1.1.1&per_page=100: $(cat "$FIX/calls.log")"; fi
hot_standard tag-exists-light; "${S[@]}" tag v1.1.1 main; publish; run_hotfix --hotfix hotfix/fix-a
accepted_candidate "AC13 a lightweight tag v1.1.1 stands, no release, no run: the start goes on" v1.1.1 1.1.1 "$tip"
hot_standard tag-exists-completed-runs; "${S[@]}" tag -a -m "earlier" v1.1.1 main; runs_json v1.1.1 completed completed; publish; run_hotfix --hotfix hotfix/fix-a
accepted_candidate "AC13 the tag stands and every run of it is completed: the start goes on" v1.1.1 1.1.1 "$tip"
for mode in 502 net; do
  hot_standard "tag-lookup-$mode"; "${S[@]}" tag -a -m "earlier" v1.1.1 main; : > "$FIX/lookup-$mode"; publish; run_hotfix --hotfix hotfix/fix-a
  refused "AC13 the tag v1.1.1 stands and the release lookup fails ($mode): the start stops" "release|read|lookup"
  if grep -qi 'cannot be read\|can.t be read\|could not be read\|not be read\|unreadable' "$R/err"; then ok "AC13 the lookup failure ($mode) says the release cannot be read"; else bad "AC13 the lookup failure ($mode) message does not say the release cannot be read: $(head -c 300 "$R/err")"; fi
done
hot_standard tag-published; "${S[@]}" tag -a -m "earlier" v1.1.1 main; : > "$FIX/published-v1.1.1"; publish; run_hotfix --hotfix hotfix/fix-a
refused "AC5 the tag v1.1.1 stands and a published release carries it" "published"
hot_standard tag-published-completed; "${S[@]}" tag -a -m "earlier" v1.1.1 main; : > "$FIX/published-v1.1.1"; runs_json v1.1.1 completed; publish; run_hotfix --hotfix hotfix/fix-a
refused "AC5 a published release, every run completed: still refused for the release" "published"
for st in in_progress queued; do
  hot_standard "tag-running-$st"; "${S[@]}" tag -a -m "earlier" v1.1.1 main; runs_json v1.1.1 completed "$st"; publish; run_hotfix --hotfix hotfix/fix-a
  refused "AC5 the tag v1.1.1 stands and one of its runs is $st" "running|going|progress|run"
done
hot_standard tag-other-exists; "${S[@]}" tag -a -m "other" v1.1.2 main; publish; run_hotfix --hotfix hotfix/fix-a
accepted_candidate "AC5 a tag of another version (v1.1.2) is no obstacle" v1.1.1 1.1.1 "$tip"

# ======================= AC6: the commits, the CI runs, the candidates =======================
for who in none other rogue; do
  hot_standard "bad-first-$who"; "${S[@]}" reset -q --hard main; echo 1.1.1 > "$R/seed/VERSION"
  cm "$who" "the offending commit ($who)"; bad_sha=$("${S[@]}" rev-parse HEAD)
  cm good "a good commit on top"; cm webflow "another good commit on top"
  tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"; publish; run_hotfix --hotfix hotfix/fix-a
  case "$who" in none) what="unsigned" ;; other) what="signed by an ssh key main does not list" ;; rogue) what="signed with a gpg key that is not the pinned web-flow key" ;; esac
  refused "AC6 the first commit of the hotfix is $what" "${bad_sha:0:7}|commit|sign"
done
hot_standard bad-tip; "${S[@]}" reset -q --hard "$first"; echo 1.1.1 > "$R/seed/VERSION"; cm none "the tip itself is unsigned"
tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"; publish; run_hotfix --hotfix hotfix/fix-a
refused "AC6 the tip of the hotfix is unsigned" "${tip:0:7}|commit|sign"
for who in good webflow; do
  hot_standard "tampered-$who"; "${S[@]}" reset -q --hard main; echo 1.1.1 > "$R/seed/VERSION"
  cm "$who" "signed, then changed"; orig=$("${S[@]}" rev-parse HEAD); t=$(tamper "$orig"); "${S[@]}" reset -q --hard "$t"
  cm good "a good commit on top"
  tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"; publish; run_hotfix --hotfix hotfix/fix-a
  refused "AC6 a commit by an allowed signer ($who) whose signature does not verify" "${t:0:7}|commit|sign"
done
hot_standard release-key-commit-from-branch-tree; "${S[@]}" reset -q --hard main; echo 1.1.1 > "$R/seed/VERSION"
printf '%s\n' "owner namespaces=\"git\" $(pub good)" "rogue namespaces=\"git\" $(pub other)" > "$R/seed/.github/policy/allowed_signers"
cm good "adds the rogue key to the branch's own signer list"; cm other "signed by the key the branch's own tree lists"; bad_sha=$("${S[@]}" rev-parse HEAD)
tip=$bad_sha; green "$tip"; candidates 1.1.1 "$tip"; publish; run_hotfix --hotfix hotfix/fix-a
refused "AC6 a commit signed by a key only the branch's own allowed_signers lists" "${bad_sha:0:7}|commit|sign"

# commit_signers.txt: a commit signed by a key listed only there is accepted; origin/main without the file is an error
hot_standard lane-commit; "${S[@]}" reset -q --hard main; echo 1.1.1 > "$R/seed/VERSION"; cm lane "signed by the lane key, listed only in commit_signers.txt"
tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"; publish; run_hotfix --hotfix hotfix/fix-a
accepted_candidate "AC6 a commit signed by a key listed only in commit_signers.txt is accepted" v1.1.1 1.1.1 "$tip"
hot_standard cs-missing; "${S[@]}" checkout -q main; "${S[@]}" rm -q .github/policy/commit_signers.txt; "${S[@]}" -c commit.gpgsign=false commit -q -m "main without commit_signers.txt"
"${S[@]}" checkout -q hotfix/fix-a; "${S[@]}" reset -q --hard main; echo 1.1.1 > "$R/seed/VERSION"; cm good "the fix"; tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"
publish; run_hotfix --hotfix hotfix/fix-a
refused "AC6 origin/main without commit_signers.txt is an error" "commit_signers.txt"

checks_case() { # checks_case NAME WORDS "check run lines"...
  local name=$1 words=$2; shift 2
  hot_standard "checks-$name"; checkruns "$tip" "$@"; publish; run_hotfix --hotfix hotfix/fix-a
  if [ "$words" = ok ]; then accepted_candidate "AC6 $name" v1.1.1 1.1.1 "$tip"; else refused "AC6 $name" "$words"; fi
}
checks_case "ci (amd64) is missing" "ci (amd64)" "ci (arm64) completed success"
checks_case "ci (arm64) is missing" "ci (arm64)" "ci (amd64) completed success"
checks_case "no check runs at all" "ci (amd64)"
checks_case "ci (amd64) is not completed (in_progress)" "ci (amd64)" "ci (amd64) in_progress null" "ci (arm64) completed success"
checks_case "ci (arm64) is not completed (queued)" "ci (arm64)" "ci (amd64) completed success" "ci (arm64) queued null"
checks_case "ci (amd64) failed" "ci (amd64)" "ci (amd64) completed failure" "ci (arm64) completed success"
checks_case "ci (arm64) was cancelled" "ci (arm64)" "ci (amd64) completed success" "ci (arm64) completed cancelled"
checks_case "ci (arm64) was skipped" "ci (arm64)" "ci (amd64) completed success" "ci (arm64) completed skipped"
checks_case "other checks of the tip do not matter" ok "ci (amd64) completed success" "ci (arm64) completed success" "lint completed failure"
# green on an earlier commit of the branch only: the checks must be those of the latest commit
hot_standard checks-earlier-only; rm -f "$FIX/checkruns-$tip.json"; green "$first"; publish; run_hotfix --hotfix hotfix/fix-a
refused "AC6 both CI runs passed on an earlier commit of the branch only, none on the tip" "ci (amd64)|ci (arm64)|check"
hot_standard checks-earlier-green-tip-red; green "$first"; checkruns "$tip" "ci (amd64) completed failure" "ci (arm64) completed success"; publish; run_hotfix --hotfix hotfix/fix-a
refused "AC6 green on an earlier commit, ci (amd64) red on the tip" "ci (amd64)"
hot_standard checks-main-tip-green; checkruns "$tip"; green "$("${S[@]}" rev-parse main)"; publish; run_hotfix --hotfix hotfix/fix-a
refused "AC6 both CI runs passed on main's tip only" "ci (amd64)|ci (arm64)|check"

cand_case() { # cand_case NAME TAGSUFFIX "ERR text"|absent   (the refusal must name the candidate tag with its suffix)
  local name=$1 suffix=$2 how=$3
  hot_standard "cand-$name"
  local t; t=$(candidate_tag 1.1.1 "$tip")$suffix
  if [ "$how" = absent ]; then rm -f "$FIX/registry/$t"; else printf '%s\n' "$how" > "$FIX/registry/$t"; fi
  publish; run_hotfix --hotfix hotfix/fix-a
  refused "AC6 $name" "$t"
}
cand_case "the production candidate tag is not in the registry" "" absent
cand_case "the fips candidate tag is not in the registry" "-fips" absent
cand_case "the registry refuses the production tag with unauthorized" "" "ERR unauthorized: authentication required"
cand_case "the registry answers the fips tag with a server error" "-fips" "ERR received unexpected HTTP status: 500 Internal Server Error"
hot_standard cand-earlier-only; rm -f "$FIX/registry/"*; candidates 1.1.1 "$first"; publish; run_hotfix --hotfix hotfix/fix-a
refused "AC6 the candidates exist for an earlier commit of the branch only" "$(candidate_tag 1.1.1 "$tip")"
hot_standard cand-wrong-version; rm -f "$FIX/registry/"*; candidates 1.1.0 "$tip"; publish; run_hotfix --hotfix hotfix/fix-a
refused "AC6 the candidates exist under main's version (1.1.0), not the hotfix's" "$(candidate_tag 1.1.1 "$tip")"

# a refusal on an earlier problem leaves the later services untouched: nothing is asked of the registry when the branch is no hotfix branch
hot_standard order; publish; run_hotfix --hotfix release/v1.2
if [ ! -s "$FIX/calls.log" ] || ! grep -q '^skopeo ' "$FIX/calls.log"; then ok "AC5 a bad branch name is refused before the registry is asked anything"; else bad "AC5 the registry was asked about a bad branch name: $(cat "$FIX/calls.log")"; fi

# ======================= AC7: the tag, signed by the release key =======================
tag_hot() { # tag_hot NAME [KEY [REV]]: hot_standard, then the tag v1.1.1 by KEY (default rel) on REV (default the tip); published
  hot_standard "$1"; if [ "${3:-}" = FIRST ]; then "${S[@]}" checkout -q "$first"; fi
  tag_signed v1.1.1 "${2:-rel}"; publish
}
tag_hot tag-accept; run_hotfix v1.1.1
accepted_candidate "AC7 a tag signed by the release key on the tip of a hotfix branch that passes every check" v1.1.1 1.1.1 "$tip"
if [ -f "$R/clone/hotfix" ] && [ "$(cat "$R/clone/hotfix"; echo x)" = "hotfix/fix-ax" ]; then ok "AC10 the release-key path writes ./hotfix: hotfix/fix-a with no newline"; else bad "AC10 ./hotfix is not 'hotfix/fix-a' without a newline: $(od -c "$R/clone/hotfix" 2>&1 | head -2)"; fi
hot_standard tag-accept-ten 1.1.9; tag_signed v1.1.10 rel; publish; run_hotfix v1.1.10
accepted_candidate "AC7 a patch number is compared as a number (v1.1.10 on a hotfix of main 1.1.9)" v1.1.10 1.1.10 "$tip"

# the release key's tag is wrong elsewhere
tag_hot tag-rel-on-first rel FIRST; run_hotfix v1.1.1
refused "AC7 the release key's tag on a commit that is not the tip of the hotfix branch (the first of two)" "tip|hotfix|latest|branch"
hot_standard tag-rel-on-release; "${S[@]}" checkout -q main; "${S[@]}" checkout -q -b release/v1.2; echo 1.2.0 > "$R/seed/VERSION"; cm good "release 1.2.0"; rtip=$("${S[@]}" rev-parse HEAD)
green "$rtip"; candidates 1.2.0 "$rtip"; tag_signed v1.2.0 rel; publish; run_hotfix v1.2.0
refused "AC7 the release key's tag on the tip of release/v1.2" "release|hotfix|branch|key|signer"
hot_standard tag-rel-on-main-commit; "${S[@]}" checkout -q main; tag_signed v1.1.1 rel; publish; run_hotfix v1.1.1
refused "AC7 the release key's tag on a commit of main, which is no hotfix tip" "hotfix|tip|branch|key|signer|version"
hot_standard tag-rel-on-feature; "${S[@]}" checkout -q -b feature/x; echo 1.1.1 > "$R/seed/VERSION"; cm good "a commit on a feature branch"; ftip=$("${S[@]}" rev-parse HEAD)
green "$ftip"; candidates 1.1.1 "$ftip"; "${S[@]}" checkout -q -f "$ftip"; tag_signed v1.1.1 rel; publish; run_hotfix v1.1.1
refused "AC7 the release key's tag on the tip of a feature branch" "hotfix|tip|branch|key|signer"
hot_standard tag-rel-after-later-commit; tag_signed v1.1.1 rel; cm good "a later commit on the hotfix branch"; later=$("${S[@]}" rev-parse HEAD); green "$later"; candidates 1.1.1 "$later"; publish; run_hotfix v1.1.1
refused "AC7 the release key's tag, and a later commit now makes the tag's commit no tip" "tip|hotfix|latest|branch"
hot_standard tag-rel-on-detached; tag_signed v1.1.1 rel; "${S[@]}" push -q origin --tags; git clone -q "$R/origin.git" "$R/clone"; run_hotfix v1.1.1
refused "AC7 the release key's tag on a commit that is on no branch of origin" "hotfix|tip|branch|key|signer"

# other keys, other tag shapes
tag_hot tag-owner-on-hotfix good; run_hotfix v1.1.1
refused "AC7 a tag signed by the owner's key on the tip of a hotfix branch" "hotfix|key|signer|owner|release"
tag_hot tag-other-key other; run_hotfix v1.1.1
refused "AC7 a tag signed by a key in neither signer file" "v1.1.1|signer|key|sign"
# the branch's own tree names rel2 as the release signer; main's file is the only one read
hot_standard tag-tree-lists; echo "release@fosterstack $(pub rel2)" > "$R/seed/.github/policy/release_tag_signer"; cm good "the branch lists rel2 as the release signer"
tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"; tag_signed v1.1.1 rel2; publish; run_hotfix v1.1.1
refused "AC7 a tag signed by a key only the branch's own release_tag_signer lists" "v1.1.1|signer|key|sign"
hot_standard tag-light; "${S[@]}" tag v1.1.1; publish; run_hotfix v1.1.1
refused "AC7 a lightweight tag on the tip of a hotfix branch" "v1.1.1|tag|annotated|sign"
hot_standard tag-unsigned; "${S[@]}" -c tag.gpgsign=false tag -a -m "release" v1.1.1; publish; run_hotfix v1.1.1
refused "AC7 an annotated tag with no signature on the tip of a hotfix branch" "v1.1.1|tag|sign"
hot_standard tag-name-differs; tag_signed v1.1.2 rel; publish; run_hotfix v1.1.2
refused "AC7 the tag's version (v1.1.2) differs from VERSION at the tip (1.1.1)" "version|v1.1.2"

# the tag's commit must pass every check of the hotfix start
tag_checks() { # tag_checks NAME WORDS SETUP...: a hotfix tip with the release key's tag, one thing wrong on the tip
  local name=$1 words=$2; shift 2
  hot_standard "tagchk-$name"; "$@"; tag_signed v1.1.1 rel; publish; run_hotfix v1.1.1
  refused "AC7 the release key's tag on a hotfix tip where $name" "$words"
}
red_amd64() { checkruns "$tip" "ci (amd64) completed failure" "ci (arm64) completed success"; }
no_arm64() { checkruns "$tip" "ci (amd64) completed success"; }
no_prod() { rm -f "$FIX/registry/$(candidate_tag 1.1.1 "$tip")"; }
no_fips() { rm -f "$FIX/registry/$(candidate_tag 1.1.1 "$tip")-fips"; }
tag_checks "ci (amd64) failed" "ci (amd64)" red_amd64
tag_checks "ci (arm64) is missing" "ci (arm64)" no_arm64
tag_checks "the production candidate is missing" "candidate|1.1.1-g" no_prod
tag_checks "the fips candidate is missing" "-fips|candidate" no_fips
hot_standard tagchk-unsigned-commit; "${S[@]}" reset -q --hard main; echo 1.1.1 > "$R/seed/VERSION"; cm none "an unsigned commit"; bad_sha=$("${S[@]}" rev-parse HEAD); cm good "good on top"
tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.1 "$tip"; tag_signed v1.1.1 rel; publish; run_hotfix v1.1.1
refused "AC7 the release key's tag on a hotfix tip with an unsigned commit in the branch" "${bad_sha:0:7}|commit|sign"
hot_standard tagchk-version-main; "${S[@]}" reset -q --hard main; echo "x" > "$R/seed/x.txt"; cm good "no VERSION change"; tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.1.0 "$tip"
tag_signed v1.1.1 rel; publish; run_hotfix v1.1.1
refused "AC7 the release key's tag on a hotfix tip whose VERSION is main's own" "version"
hot_standard tagchk-main-moved; tag_signed v1.1.1 rel; "${S[@]}" checkout -q main; echo m > "$R/seed/m.txt"; "${S[@]}" add -A; "${S[@]}" -c commit.gpgsign=false commit -q -m "main moves"; publish; run_hotfix v1.1.1
refused "AC7 the release key's tag on a hotfix tip that does not hold main's tip" "main|tip|behind|base|contain"

# the owner's tag on release/vX.Y's tip behaves exactly as REQ-REL-017 says: it passes; and the owner's tag, signed correctly, is still checked there
hot_standard owner-on-release; "${S[@]}" checkout -q main; "${S[@]}" checkout -q -b release/v1.2; echo 1.2.0 > "$R/seed/VERSION"; cm good "release 1.2.0"; cm webflow "second commit"
rtip=$("${S[@]}" rev-parse HEAD); green "$rtip"; candidates 1.2.0 "$rtip"; tag_signed v1.2.0 good; publish; run_hotfix v1.2.0
accepted_candidate "AC7 the owner's tag on the tip of release/v1.2 still passes" v1.2.0 1.2.0 "$rtip"
if [ ! -e "$R/clone/hotfix" ]; then ok "AC10 the owner's tag path writes no ./hotfix"; else bad "AC10 ./hotfix was written on the owner's tag path: $(cat "$R/clone/hotfix")"; fi
hot_standard owner-on-release-later; "${S[@]}" checkout -q main; "${S[@]}" checkout -q -b release/v1.2; echo 1.2.0 > "$R/seed/VERSION"; cm good "release 1.2.0"; tag_signed v1.2.0 good
cm good "a later commit"; rtip=$("${S[@]}" rev-parse HEAD); green "$rtip"; candidates 1.2.0 "$rtip"; publish; run_hotfix v1.2.0
refused "AC7 the owner's tag, a later commit on release/v1.2: still refused" "release/v1.2|branch|tip|latest"
# a hotfix branch and a release branch together: the release key's tag on the release tip stays refused, the owner's tag on the hotfix tip stays refused
hot_standard both-branches; "${S[@]}" checkout -q main; "${S[@]}" checkout -q -b release/v1.2; echo 1.2.0 > "$R/seed/VERSION"; cm good "release 1.2.0"; rtip=$("${S[@]}" rev-parse HEAD)
green "$rtip"; candidates 1.2.0 "$rtip"; tag_signed v1.2.0 rel; "${S[@]}" checkout -q hotfix/fix-a; publish; run_hotfix v1.2.0
refused "AC7 the release key's tag on release/v1.2's tip, with a good hotfix branch beside it" "release|hotfix|branch|key|signer"

# ======================= AC8: tag-sign-prepare.sh reads the commit from tag-request/commit =======================
prep="$work/prep"; mkdir -p "$prep/bin" "$prep/tag-request"
cp "$here/tag-sign.py" "$prep/bin/" 2> /dev/null || bad "AC8 bin/tag-sign.py is missing next to this test"
req_commit=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; sha_env=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
printf '%s' v1.1.1 > "$prep/tag-request/tag"; printf '%s' "$req_commit" > "$prep/tag-request/commit"; printf '%s' 1700000000 > "$prep/tag-request/time"; printf 'Patch release v1.1.1\n' > "$prep/tag-request/notes.md"
rc=0; ( cd "$prep" && GITHUB_SHA=$sha_env bash "$here/tag-sign-prepare.sh" ) > "$prep/out" 2>&1 || rc=$?
if [ "$rc" = 0 ] && [ -s "$prep/tag-work/tag.object" ]; then ok "AC8 tag-sign-prepare.sh runs with tag-request/commit differing from GITHUB_SHA"; else bad "AC8 tag-sign-prepare.sh exit $rc: $(head -c 300 "$prep/out")"; fi
if grep -qx "object $req_commit" "$prep/tag-work/tag.object" 2> /dev/null; then ok "AC8 the prepared tag object names the commit of tag-request/commit"; else bad "AC8 the tag object does not name $req_commit: $(head -3 "$prep/tag-work/tag.object" 2> /dev/null)"; fi
if ! grep -q "$sha_env" "$prep/tag-work/tag.object" 2> /dev/null && [ -s "$prep/tag-work/tag.object" ]; then ok "AC8 GITHUB_SHA appears nowhere in the tag object"; else bad "AC8 the tag object names GITHUB_SHA ($sha_env)"; fi
if grep -qx "tag v1.1.1" "$prep/tag-work/tag.object" 2> /dev/null && grep -q "^tagger .* 1700000000 +0000\$" "$prep/tag-work/tag.object" 2> /dev/null && tail -1 "$prep/tag-work/tag.object" | grep -qx "Patch release v1.1.1"; then ok "AC8 the tag, the time and the notes still come from tag-request"; else bad "AC8 the tag object lost its tag, time or notes: $(cat "$prep/tag-work/tag.object" 2> /dev/null)"; fi
# another request, another commit: the object follows the file, and it does not need GITHUB_SHA at all
rm -rf "$prep/tag-work"; other_commit=cccccccccccccccccccccccccccccccccccccccc; printf '%s' "$other_commit" > "$prep/tag-request/commit"
rc=0; ( cd "$prep" && env -u GITHUB_SHA bash "$here/tag-sign-prepare.sh" ) > "$prep/out" 2>&1 || rc=$?
if [ "$rc" = 0 ] && grep -qx "object $other_commit" "$prep/tag-work/tag.object" 2> /dev/null; then ok "AC8 with GITHUB_SHA unset the object still names tag-request/commit"; else bad "AC8 without GITHUB_SHA: exit $rc: $(head -c 300 "$prep/out")"; fi
if [ -s "$prep/tag-work/tag.digest" ]; then ok "AC8 the digest the release key signs is written too"; else bad "AC8 tag-work/tag.digest is missing"; fi

echo "release-hotfix-verify: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
