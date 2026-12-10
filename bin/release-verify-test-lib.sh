#!/usr/bin/env bash
# Shared by bin/release-tag-verify-test.sh and bin/release-hotfix-verify-test.sh (sourced, never run): the throwaway
# keys, the fake `gh`
# and `skopeo`, a real bare origin with a seed clone per case, signed commits and tags, and the checks both files make
# on the result.
# The caller sets `script` (bin/release-tag-verify.sh) before sourcing. Needs git, gpg, ssh-keygen, jq.
work=$(mktemp -d)
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
trap 'for h in "$work"/gpg-*; do gpgconf --homedir "$h" --kill all 2> /dev/null || true; done; rm -rf "$work"' EXIT
pass=0 failn=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }

# ---- keys: ssh signers (good: the owner, listed in allowed_signers; other: listed nowhere; lane: listed only in
# commit_signers.txt;
#      rel and rel2: RSA keys as the KMS key is, rel listed in release_tag_signer), gpg keys (webflow: pinned on main;
# rogue: not) ----
mkdir "$work/keys"
for k in good other lane; do ssh-keygen -q -t ed25519 -N '' -C "$k" -f "$work/keys/$k"; done
for k in rel rel2; do ssh-keygen -q -t rsa -b 3072 -N '' -C "$k" -f "$work/keys/$k"; done
pub() { cut -d' ' -f1,2 "$work/keys/$1.pub"; }
for g in webflow rogue; do
  mkdir -m 700 "$work/gpg-$g"
  GNUPGHOME="$work/gpg-$g" gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
    --quick-generate-key "GitHub <$g@example.invalid>" ed25519 sign never 2> /dev/null
done
fpr() { GNUPGHOME="$work/gpg-$1" gpg --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}'; }
GNUPGHOME="$work/gpg-webflow" gpg --armor --export > "$work/webflow.pub.asc"

# ---- fakes on PATH ----
mkdir "$work/fakebin"
cat > "$work/fakebin/gh" <<'EOF'
#!/usr/bin/env bash
# fake gh: `gh api repos/$GITHUB_REPOSITORY/commits/<sha>/check-runs [flags]` answers from $FIX/checkruns-<sha>.json and
# applies --jq/-q; `gh api repos/$GITHUB_REPOSITORY/releases/tags/<tag>` exits 0 (HTTP 200) when $FIX/published-<tag>
# exists, else 1 with real gh's `gh: Not Found (HTTP 404)` on stderr; $FIX/lookup-502 (HTTP 502) or $FIX/lookup-net
# (no HTTP status) make every lookup fail that way.
# Nothing may read the run list: `actions/runs` is answered with exit 99, so the case fails.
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
  "repos/$GITHUB_REPOSITORY/actions/runs"*) echo "fake gh: nothing may read the run list: $raw" >&2; exit 99 ;;
esac
sha=$(sed -n "s#^repos/$GITHUB_REPOSITORY/commits/\([0-9a-f]\{40\}\)/check-runs\$#\1#p" <<< "${path#/}")
[ -n "$sha" ] || { echo "fake gh: unexpected api path: $path" >&2; exit 99; }
f="$FIX/checkruns-$sha.json"
[ -f "$f" ] || f="$FIX/checkruns-none.json"
if [ -n "$jq_expr" ]; then jq -r "$jq_expr" "$f"; else cat "$f"; fi
EOF
cat > "$work/fakebin/skopeo" <<'EOF'
#!/usr/bin/env bash
# fake skopeo: only `skopeo inspect --format '{{.Digest}}' docker://ghcr.io/fosterstack/cache-candidates:<tag>`;
# $FIX/registry/<tag> holds the digest, "ERR text" makes the registry answer with that error, and a missing file is
# the registry's "not found"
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
case "$ref" in
  docker://ghcr.io/fosterstack/cache-candidates:*) tag=${ref##*:} ;;
  *) echo "fake skopeo: unexpected image: $ref" >&2; exit 99 ;;
esac
f="$FIX/registry/$tag"
if [ ! -f "$f" ]; then
  echo "FATA[0000] reading manifest $tag in ghcr.io/fosterstack/cache-candidates: manifest unknown" >&2; exit 1
fi
if grep -q '^ERR ' "$f"; then sed 's/^ERR //' "$f" >&2; exit 1; fi
cat "$f"
EOF
chmod +x "$work/fakebin/gh" "$work/fakebin/skopeo"

# ---- one throwaway repository per case ----
# new_repo NAME [MAINVERSION]: bare origin, a seed clone with main (the pinned signers, the release signer, the web-flow
# key, VERSION
# MAINVERSION, default 1.1.0); R is the case's folder, S the git command of the seed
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
  "${S[@]}" add -A
  "${S[@]}" -c commit.gpgsign=false commit -q -m "main base (unsigned: reachable from main, never checked)"
  "${S[@]}" remote add origin "$R/origin.git"
  "${S[@]}" push -q origin main
}
# cm SIGNER MESSAGE: one commit on the seed's current branch.
# SIGNER: good | other | lane (ssh; lane is listed only in commit_signers.txt) | webflow | rogue (gpg) | none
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
# tag_signed NAME [KEY]: annotated tag signed with an ssh key (default good, the owner) on the seed's HEAD
tag_signed() { "${S[@]}" -c gpg.format=ssh -c "user.signingkey=$work/keys/${2:-good}" tag -s -m "release $1" "$1"; }
# tamper REV: the commit REV with its message changed after it was signed, written as a new commit object
# (the signature no longer matches); prints its id
tamper() {
  "${S[@]}" cat-file commit "$1" | sed '$ s/$/ (changed after signing)/' | "${S[@]}" hash-object -t commit -w --stdin
}
digest_of() { printf 'sha256:%s\n' "$(printf '%s' "$1" | sha256sum | cut -d' ' -f1)"; }
checkruns() { # checkruns SHA "name status conclusion"...
  local sha=$1; shift
  printf '%s\n' "$@" | jq -R -s '{check_runs: [split("\n")[] | select(length>0) | split(" ")
    | {name: (.[0:-2] | join(" ")), status: .[-2], conclusion: (if .[-1]=="null" then null else .[-1] end)}]}
    | .total_count=(.check_runs|length)' > "$FIX/checkruns-$sha.json"
}
green() { checkruns "$1" "ci (amd64) completed success" "ci (arm64) completed success" "candidate completed success" "lint completed success"; }
candidate_tag() { echo "$1-g${2:0:12}"; }
candidates() { # candidates VERSION SHA: both candidate tags in the private registry
  local t; t=$(candidate_tag "$1" "$2")
  digest_of "$t" > "$FIX/registry/$t"; digest_of "$t-fips" > "$FIX/registry/$t-fips"
}
# publish [TAG]: push everything and clone it fresh, as the workflow's checkout with tags and remote branches does;
# the clone is on main, or with TAG its working tree is the TAG's tree
publish() {
  "${S[@]}" push -q origin --all; "${S[@]}" push -q origin --tags
  git clone -q "$R/origin.git" "$R/clone"
  [ -z "${1:-}" ] || git -C "$R/clone" checkout -q --detach "refs/tags/$1" 2> /dev/null || true
}
# run_verify ARG...: `release-tag-verify.sh ARG...` in the clone with the fakes first on PATH; rc, $R/err, $R/out.
# Starts with none of the files a run writes.
run_verify() {
  rc=0; rm -rf "$R/clone/candidate.json" "$R/clone/tag-request" "$R/clone/hotfix"
  ( cd "$R/clone" && PATH="$work/fakebin:$PATH" GITHUB_REPOSITORY=fosterstack/cache GH_TOKEN=test-token-not-real \
      GITHUB_SHA=ffffffffffffffffffffffffffffffffffffffff bash "$script" "$@" ) > "$R/out" 2> "$R/err" || rc=$?
}
had_call() { grep -qF -- "$1" "$FIX/calls.log" 2> /dev/null; }
# no_extra_files NAME: the files of the old scheme are never written (the tag request, the hotfix branch name); the one
# place to say so
no_extra_files() {
  if [ -e "$R/clone/tag-request" ]; then bad "$1: tag-request was written"; return 1; fi
  if [ -e "$R/clone/hotfix" ]; then bad "$1: ./hotfix was written"; return 1; fi
}
# refused NAME [WORD|WORD...]: exit 1, exactly one stderr line starting "release-tag-verify: " that holds at least one
# of the words
# (a substring, any case), and none of candidate.json, tag-request, hotfix
refused() {
  local name=$1 words=${2:-} w hit=n lines
  lines=$(wc -l < "$R/err")
  if [ "$rc" != 1 ]; then bad "$name: exit $rc, wanted 1 (stderr: $(head -c 200 "$R/err"))"; return; fi
  if [ -e "$R/clone/candidate.json" ]; then bad "$name: candidate.json was written on a refusal"; return; fi
  no_extra_files "$name" || return
  if [ "$lines" != 1 ] || [ "$(head -1 "$R/err" | cut -c1-20)" != 'release-tag-verify: ' ]; then
    bad "$name: stderr is not the one line 'release-tag-verify: ...': $(head -c 300 "$R/err")"; return
  fi
  if [ -n "$words" ]; then
    local IFS='|' line; line=$(head -1 "$R/err" | tr '[:upper:]' '[:lower:]')
    for w in $words; do
      w=$(printf '%s' "$w" | tr '[:upper:]' '[:lower:]')
      case "$line" in *"$w"*) hit=y ;; esac
    done
    if [ "$hit" = n ]; then bad "$name: refused, but the line names none of '$words': $(head -1 "$R/err")"; return; fi
  fi
  ok "$name -> refused naming ${words:-the problem}"
}
# accepted NAME: exit 0, a candidate.json, and none of the files of the old scheme
accepted() {
  if [ "$rc" != 0 ] || [ ! -f "$R/clone/candidate.json" ]; then
    bad "$1: rc=$rc, wanted acceptance; stderr: $(head -c 300 "$R/err" 2> /dev/null)"; return 1
  fi
  no_extra_files "$1" || return 1
  ok "$1"
}
# accepted_candidate NAME TAG VERSION COMMIT: accepted, and candidate.json holds exactly what the notes define
accepted_candidate() {
  local want ct
  accepted "$1 -> exit 0, no tag-request, no ./hotfix" || return 0
  ct=$(candidate_tag "$3" "$4")
  want=$(jq -S -n --arg t "$2" --arg v "$3" --arg c "$4" --arg p "$(digest_of "$ct")" \
    --arg f "$(digest_of "$ct-fips")" '{tag: $t, commit: $c, version: $v, production: $p, fips: $f}')
  if [ "$(jq -S . "$R/clone/candidate.json" 2> /dev/null)" = "$want" ]; then
    ok "$1 -> candidate.json holds the tag, the commit, the version and the two digests"
  else bad "$1: candidate.json is not what the notes define: $(cat "$R/clone/candidate.json" 2> /dev/null)"; fi
}
# not_listed NAME TAG: the refusal of a tag no allowed signer signed, in the words of the notes, and the same files left
# unwritten
not_listed() {
  local want="release-tag-verify: $2 is not signed by a key origin/main's allowed_signers lists"
  if [ "$rc" = 1 ] && [ "$(cat "$R/err")" = "$want" ] && [ ! -e "$R/clone/candidate.json" ]; then
    no_extra_files "$1" && ok "$1"
  else bad "$1: exit $rc, stderr '$(head -c 300 "$R/err")', wanted exactly '$want' and no candidate.json"; fi
}
