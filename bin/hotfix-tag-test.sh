#!/usr/bin/env bash
# proves: REQ-REL-017-AC1, REQ-REL-018-AC1, REQ-REL-018-AC3, REQ-REL-018-AC13, REQ-REL-018-AC14, REQ-REL-018-AC15, REQ-REL-018-AC16, REQ-REL-018-AC17, REQ-REL-019-AC1, REQ-REL-019-AC2, REQ-REL-019-AC3, REQ-REL-019-AC4
# A hotfix is released by a pushed tag vX.Y.Z that nobody signed (REQ-REL-018); the owner's signed tag is unchanged.
#  A bin/release-tag-verify.sh TAG: the unsigned hotfix tag (b) and the owner's signed tag (a), then the commit checks
#    (real throwaway origin, signed commits, fake gh and skopeo on PATH; nothing touches the network).
#  B bin/chain-verify.py policy make: which ref a patch tag accepts.
#  C the step of publish.yml that finds the Release run: run for real against a stub gh.
#  D the workflow text as parsed YAML, the removed files, and no text of the old start anywhere.
#  E version.sh: a tag is the start, a dispatch is not.
#  F bin/tag-notes.py tag-notes: the release notes from `git cat-file tag` of an unsigned annotated tag.
#  G bin/nothing-to-release.sh RANGE: which changes need no release (real throwaway repositories).
#  H the last step of ci.yml's candidate job, which sets the check `release` when no release is needed (stub gh).
#  I publish.yml for a merge that needs no release: the job that tests the change, which jobs and steps run, the tag
#    merged back.
# Every refusal of A is exit 1, exactly one stderr line "release-tag-verify: ...", and no candidate.json.
# Needs git, gpg, ssh-keygen, jq, python3 with yaml.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
script="$here/release-tag-verify.sh"
work=$(mktemp -d -t pipeline-hotfix-test.XXXXXX)
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
trap 'gpgconf --homedir "$work/gpg-webflow" --kill all 2> /dev/null || true; [ -d "$work" ] && rm -rf -- "$work"' EXIT
pass=0 failn=0
ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }

# ---- keys: ssh (good: the owner, listed in allowed_signers; other: listed nowhere; lane: only in commit_signers.txt),
# gpg (webflow: pinned on main, stands for GitHub's web-flow key) ----
mkdir "$work/keys"
for k in good other lane; do ssh-keygen -q -t ed25519 -N '' -C "$k" -f "$work/keys/$k"; done
pub() { cut -d' ' -f1,2 "$work/keys/$1.pub"; }
mkdir -m 700 "$work/gpg-webflow"
GNUPGHOME="$work/gpg-webflow" gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
  --quick-generate-key "GitHub <webflow@example.invalid>" ed25519 sign never 2> /dev/null
GNUPGHOME="$work/gpg-webflow" gpg --armor --export > "$work/webflow.pub.asc"
wf_fpr=$(GNUPGHOME="$work/gpg-webflow" gpg --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')

# ---- fake gh and skopeo ----
mkdir "$work/fakebin"
cat > "$work/fakebin/gh" <<'FAKE'
#!/usr/bin/env bash
# `gh api repos/$GITHUB_REPOSITORY/commits/<sha>/check-runs` answers from $FIX/checkruns-<sha>.json (and applies
# --jq). Anything else exits 99.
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
raw=${path#/}; path=${path%%\?*}
sha=$(sed -n "s#^repos/$GITHUB_REPOSITORY/commits/\([0-9a-f]\{40\}\)/check-runs\$#\1#p" <<< "${path#/}")
[ -n "$sha" ] || { echo "fake gh: unexpected api path: $path" >&2; exit 99; }
f="$FIX/checkruns-$sha.json"; [ -f "$f" ] || f="$FIX/checkruns-none.json"
if [ -n "$jq_expr" ]; then jq -r "$jq_expr" "$f"; else cat "$f"; fi
FAKE
cat > "$work/fakebin/skopeo" <<'FAKE'
#!/usr/bin/env bash
# `skopeo inspect --format '{{.Digest}}' docker://ghcr.io/fosterstack/cache-candidates:<tag>`: $FIX/registry/<tag>
# holds the digest; a missing file is the registry's "manifest unknown".
echo "skopeo $*" >> "$FIX/calls.log"
[ "${1:-}" = inspect ] || { echo "fake skopeo: only inspect is faked: $*" >&2; exit 99; }
ref=""; for a in "$@"; do case "$a" in docker://*) ref=$a ;; esac; done
case "$ref" in docker://ghcr.io/fosterstack/cache-candidates:*) tag=${ref##*:} ;; *) exit 99 ;; esac
f="$FIX/registry/$tag"
[ -f "$f" ] || { echo "FATA[0000] reading manifest $tag: manifest unknown" >&2; exit 1; }
cat "$f"
FAKE
chmod +x "$work/fakebin/gh" "$work/fakebin/skopeo"

# ---- one throwaway repository per case ----
# new_repo ID: bare origin and a seed clone on main (the signer files, the web-flow key, VERSION 1.1.0); R is the
# case's folder, S the git command of the seed
new_repo() {
  R="$work/$1"; mkdir -p "$R/fx/registry"; FIX="$R/fx"; export FIX
  echo '{"check_runs": [], "total_count": 0}' > "$FIX/checkruns-none.json"
  git init -q --bare -b main "$R/origin.git"
  git init -q -b main "$R/seed"
  S=(git -C "$R/seed")
  mkdir -p "$R/seed/.github/policy"
  printf '%s\n' "owner namespaces=\"git\" $(pub good)" > "$R/seed/.github/policy/allowed_signers"
  printf '%s\n' "lane namespaces=\"git\" $(pub lane)" > "$R/seed/.github/policy/commit_signers.txt"
  cp "$work/webflow.pub.asc" "$R/seed/.github/policy/github-web-flow.gpg"
  echo 1.1.0 > "$R/seed/VERSION"
  "${S[@]}" add -A
  "${S[@]}" -c commit.gpgsign=false commit -q -m "main base (unsigned: reachable from main, never checked)"
  "${S[@]}" remote add origin "$R/origin.git"
  "${S[@]}" push -q origin main
}
# cm SIGNER MESSAGE: one commit on the seed's branch. SIGNER: good | other | lane | webflow | none
cm() {
  local who=$1 msg=$2
  echo "$msg" >> "$R/seed/work.txt"; "${S[@]}" add -A
  case "$who" in
    good|other|lane)
      "${S[@]}" -c gpg.format=ssh -c "user.signingkey=$work/keys/$who" -c commit.gpgsign=true commit -q -m "$msg" ;;
    webflow)
      GNUPGHOME="$work/gpg-webflow" "${S[@]}" -c gpg.format=openpgp -c "user.signingkey=$wf_fpr" \
        -c commit.gpgsign=true commit -q -m "$msg" ;;
    *) "${S[@]}" -c commit.gpgsign=false commit -q -m "$msg" ;;
  esac
}
tag_signed() { "${S[@]}" -c gpg.format=ssh -c "user.signingkey=$work/keys/${2:-good}" tag -s -m "release $1" "$1"; }
digest_of() { printf 'sha256:%s\n' "$(printf '%s' "$1" | sha256sum | cut -d' ' -f1)"; }
checkruns() { # checkruns SHA "name status conclusion"...
  local sha=$1; shift
  printf '%s\n' "$@" | jq -R -s '{check_runs: [split("\n")[] | select(length>0) | split(" ")
    | {name: (.[0:-2] | join(" ")), status: .[-2], conclusion: (if .[-1]=="null" then null else .[-1] end)}]}
    | .total_count=(.check_runs|length)' > "$FIX/checkruns-$sha.json"
}
green() { checkruns "$1" "ci (amd64) completed success" "ci (arm64) completed success" "candidate completed success" \
  "lint completed success"; }
candidate_tag() { echo "$1-g${2:0:12}"; }
candidates() { local t; t=$(candidate_tag "$1" "$2"); digest_of "$t" > "$FIX/registry/$t"; digest_of "$t-fips" > "$FIX/registry/$t-fips"; }
# publish: push everything and clone it fresh, as the workflow's checkout with tags and remote branches does
publish() { "${S[@]}" push -q origin --all; "${S[@]}" push -q origin --tags; rm -rf "$R/clone"; git clone -q "$R/origin.git" "$R/clone"; }
run_verify() { # run_verify ARG...: release-tag-verify.sh in the clone with the fakes first on PATH
  rc=0; rm -f "$R/clone/candidate.json"
  ( cd "$R/clone" && PATH="$work/fakebin:$PATH" GITHUB_REPOSITORY=fosterstack/cache GH_TOKEN=test-token-not-real \
      GITHUB_SHA=ffffffffffffffffffffffffffffffffffffffff bash "$script" "$@" ) > "$R/out" 2> "$R/err" || rc=$?
}
# refused NAME [WORD|WORD...]: exit 1, exactly one stderr line "release-tag-verify: ..." that holds one of the words
# (any case), and no candidate.json
refused() {
  local name=$1 words=${2:-} w line hit=n
  if [ "$rc" != 1 ]; then bad "$name: exit $rc, wanted 1 (stderr: $(head -c 200 "$R/err"))"; return; fi
  if [ -e "$R/clone/candidate.json" ]; then bad "$name: candidate.json was written on a refusal"; return; fi
  if [ "$(wc -l < "$R/err")" != 1 ] || [ "$(head -1 "$R/err" | cut -c1-20)" != 'release-tag-verify: ' ]; then
    bad "$name: stderr is not the one line 'release-tag-verify: ...': $(head -c 300 "$R/err")"; return
  fi
  if [ -n "$words" ]; then
    local IFS='|'; line=$(head -1 "$R/err" | tr '[:upper:]' '[:lower:]')
    for w in $words; do
      w=$(printf '%s' "$w" | tr '[:upper:]' '[:lower:]')
      case "$line" in *"$w"*) hit=y ;; esac
    done
    [ "$hit" = y ] || { bad "$name: refused, but the line names none of '$words': $(head -1 "$R/err")"; return; }
  fi
  ok "$name -> refused"
}
# accepted NAME TAG VERSION COMMIT: exit 0 and candidate.json holds exactly tag, commit, version and both digests
accepted() {
  local want ct
  if [ "$rc" != 0 ] || [ ! -f "$R/clone/candidate.json" ]; then
    bad "$1: rc=$rc, wanted acceptance; stderr: $(head -c 300 "$R/err" 2> /dev/null)"; return
  fi
  ct=$(candidate_tag "$3" "$4")
  want=$(jq -S -n --arg t "$2" --arg v "$3" --arg c "$4" --arg p "$(digest_of "$ct")" --arg f "$(digest_of "$ct-fips")" \
    '{tag: $t, commit: $c, version: $v, production: $p, fips: $f}')
  if [ "$(jq -S . "$R/clone/candidate.json" 2> /dev/null)" = "$want" ]; then ok "$1 -> candidate.json is exact"
  else bad "$1: candidate.json is not exact: $(cat "$R/clone/candidate.json" 2> /dev/null)"; fi
}


# ---- A. release-tag-verify.sh, the unsigned hotfix tag (b) ----
# branch_repo ID BRANCH [VERSION]: BRANCH from main with one owner-signed commit that sets VERSION (default 1.1.1); a
# commit whose first 12 hex hold a letter; all green; the seed stays on the branch at its tip; nothing tagged or pushed
branch_repo() {
  new_repo "$1"; hver=${3:-1.1.1}
  "${S[@]}" checkout -q -b "$2"
  echo "$hver" > "$R/seed/VERSION"; cm good "the fix"
  while ! [[ $("${S[@]}" rev-parse HEAD | cut -c1-12) =~ [a-f] ]]; do cm good "again"; done
  settle_tip
}
hotfix_repo() { branch_repo "$1" "hotfix/${2:-x}" "${3:-}"; }   # hotfix_repo ID [NAME [VERSION]]
settle_tip() { tip=$("${S[@]}" rev-parse HEAD); hex=${tip:0:12}; green "$tip"; candidates "$hver" "$tip"; }
lt() { "${S[@]}" tag "${1:-v$hver}" "${2:-$tip}"; }   # a lightweight tag, by default v$hver on the tip
# an annotated tag nobody signed, the form a patch release needs (its message becomes the release notes)
at() { "${S[@]}" -c tag.gpgsign=false tag -a -m "Patch release ${1:-v$hver}" "${1:-v$hver}" "${2:-$tip}"; }

mkdir "$work/nolist"
printf '%s\n' '#!/usr/bin/env bash' \
  'for a in "$@"; do [ "$a" != rev-list ] || { echo "fatal: the listing failed" >&2; exit 128; }; done' \
  "exec $(command -v git) \"\$@\"" > "$work/nolist/git"
chmod +x "$work/nolist/git"
hotfix_repo good; at; publish; run_verify v1.1.1
accepted "AC14 an annotated unsigned tag on the newest commit of hotfix/x, all green" v1.1.1 1.1.1 "$tip"
grep -qF "commits/$tip/check-runs" "$FIX/calls.log" && ok "AC14 gh was asked for the check runs of the tagged commit" ||
  bad "AC14 gh was not asked for the check runs of $tip"
grep -qF "docker://ghcr.io/fosterstack/cache-candidates:1.1.1-g$hex-fips" "$FIX/calls.log" &&
  ok "AC14 skopeo was asked for the fips candidate of the commit" || bad "AC14 skopeo was not asked for the fips candidate"
PATH="$work/nolist:$PATH" run_verify v1.1.1
refused "AC14 git rev-list fails under the hotfix tag: no commit was checked"

# every kind of tag that is not the owner's signed one
hotfix_repo lightweight; lt; publish; run_verify v1.1.1
refused "AC13 a lightweight tag on the newest commit of hotfix/x, all green" "annotated|lightweight|tag object"
hotfix_repo signed-other; tag_signed v1.1.1 other; publish; run_verify v1.1.1
refused "AC14 a tag signed by a key that is not in allowed_signers carries no notes tag-notes accepts" "signed|notes|message|tag"
hotfix_repo signed-lane; tag_signed v1.1.1 lane; publish; run_verify v1.1.1
refused "AC14 a tag signed by a commit-only signer is no hotfix tag either" "signed|notes|message|tag"
# an unsigned tag whose message tag-notes.py cannot turn into release notes (verbatim: git must not tidy the blank line away)
atm() { "${S[@]}" -c tag.gpgsign=false tag -a --cleanup=verbatim -F "$1" v1.1.1 "$tip"; }   # atm MESSAGE-FILE
hotfix_repo msg-empty; : > "$work/m"; atm "$work/m"; publish; run_verify v1.1.1
refused "AC14 an annotated unsigned tag with an empty message" "message|notes|empty|blank"
hotfix_repo msg-blank-first; printf '\n%s\n' "text after a blank first line" > "$work/m"; atm "$work/m"; publish; run_verify v1.1.1
refused "AC14 an annotated unsigned tag whose message starts with a blank line" "message|notes|empty|blank|first"
hotfix_repo msg-autolink; printf '%s\n' "Patch release v1.1.1" "" "<https://example.invalid/x>" > "$work/m"; atm "$work/m"; publish; run_verify v1.1.1
refused "AC14 an annotated unsigned tag whose message holds an autolink tag-notes.py refuses" "message|notes|markdown|line"
hotfix_repo owner-on-hotfix; tag_signed v1.1.1; publish; run_verify v1.1.1
refused "AC14 the owner's signed tag takes the owner's path: a hotfix tip is no tip of a release branch" release/v1.1

# the patch number: greater than main's, same X.Y
hotfix_repo z2 x 1.1.2; at; publish; run_verify v1.1.2; accepted "AC14 Z is main's plus two" v1.1.2 1.1.2 "$tip"
hotfix_repo z5 x 1.1.5; at; publish; run_verify v1.1.5; accepted "AC14 Z is main's plus five" v1.1.5 1.1.5 "$tip"
for v in 1.1.0 1.2.0 2.0.0 1.0.5; do
  hotfix_repo "z-$v" x "$v"; at; publish; run_verify "v$v"; refused "AC14 the tag v$v with main at 1.1.0" "version|patch|greater|main"
done
hotfix_repo vermis x 1.1.2; at v1.1.1; publish; run_verify v1.1.1; refused "AC14 VERSION at the commit is not the tag's" version
hotfix_repo vermis2 x 1.1.1; at v1.1.2; publish; run_verify v1.1.2; refused "AC14 VERSION at the commit is lower than the tag's" version

# (d) a tag a failed run left just stays: the next patch number is accepted beside it
hotfix_repo leftover; at v1.1.1; echo 1.1.2 > "$R/seed/VERSION"; cm good "second try"; hver=1.1.2; settle_tip; at v1.1.2
publish; run_verify v1.1.2
accepted "AC14 v1.1.2 on a new commit beside an older lane tag v1.1.1 on the previous commit" v1.1.2 1.1.2 "$tip"
run_verify v1.1.1; refused "AC14 the older tag v1.1.1 is no longer on the tip of its branch" "newest|latest|branch|commit"

# one fixture, many names: every tag below points at the newest commit of hotfix/x
names=("v" "v1" "v1.2" "v1.2.3-rc1" "v1.1.1-rc1" "01.2.3" "1.1.1" "v1.1.1.1" "v1.1.1+x" "foo" "hotfix-start-x-HEX"
  "hotfix-start-x" "hotfix-start-x-HEXzzz" "Hotfix-start-x-HEX")
hotfix_repo names
for n in "${names[@]}"; do at "${n//HEX/$hex}" 2> /dev/null; done
publish
for n in "${names[@]}"; do run_verify "${n//HEX/$hex}"; refused "AC13 the name $n"; done
at v1.1.1; publish; run_verify v1.1.1; accepted "AC13 control: the exact name on the same fixture" v1.1.1 1.1.1 "$tip"
run_verify --hotfix hotfix/x; refused "AC13 the --hotfix form is gone" usage
run_verify v1.1.1 extra; refused "AC13 two arguments are a usage refusal" usage
run_verify; refused "AC13 no argument is a usage refusal" usage

# the branch: the tag's commit must be the newest commit of exactly one hotfix branch
hotfix_repo slash a/b; at; publish; run_verify v1.1.1; refused "AC14 hotfix/a/b is no hotfix branch" "branch|hotfix"
hotfix_repo dots a.b_c-1.2; at; publish; run_verify v1.1.1
accepted "AC14 a NAME of letters, digits, dot, underscore and dash" v1.1.1 1.1.1 "$tip"
hotfix_repo two-branches; "${S[@]}" branch hotfix/y; at; publish; run_verify v1.1.1
refused "AC14 two hotfix branches at the same tip" "branch|hotfix|one"
hotfix_repo moved; at; old=$tip; cm good "a later commit"; settle_tip; publish
run_verify v1.1.1; refused "AC14 the branch has moved on since the tag" "newest|latest|branch|commit"
for b in release/v1.1 feature/y other; do
  branch_repo "on-$b" "$b"; at; publish; run_verify v1.1.1; refused "AC14 the tip of $b is no hotfix branch" "branch|hotfix"
done
hotfix_repo on-main; at v1.1.1 main; publish; run_verify v1.1.1; refused "AC14 a tag on main's own tip" "branch|hotfix|version"
hotfix_repo main-moved; "${S[@]}" checkout -q main; cm none "main moves on"; "${S[@]}" checkout -q hotfix/x
at; publish; run_verify v1.1.1; refused "AC14 the branch does not hold main's tip" main

# the commit checks, for both paths
for who in none other; do
  hotfix_repo "unsigned-$who"; cm "$who" "a commit nobody allowed"; cm good "a good one on top"; settle_tip; at; publish
  run_verify v1.1.1; refused "AC14 one commit since main is ($who) signed by no allowed signer" signed
done
hotfix_repo okwho; cm lane "a lane commit"; cm webflow "a web-flow commit"; settle_tip; at; publish
run_verify v1.1.1; accepted "AC14 lane (commit_signers.txt) and web-flow signed commits are accepted" v1.1.1 1.1.1 "$tip"
for miss in "ci (amd64)" "ci (arm64)" candidate; do
  hotfix_repo "miss-$miss"
  lines=(); for c in "ci (amd64)" "ci (arm64)" candidate; do [ "$c" = "$miss" ] || lines+=("$c completed success"); done
  checkruns "$tip" "${lines[@]}"; at; publish; run_verify v1.1.1
  refused "AC14 the check run $miss is missing" "check run"
done
hotfix_repo failed-check; checkruns "$tip" "ci (amd64) completed success" "ci (arm64) completed failure" "candidate completed success"
at; publish; run_verify v1.1.1; refused "AC14 ci (arm64) failed" "check run"
for suffix in "" "-fips"; do
  hotfix_repo "nocand$suffix"; rm -f "$FIX/registry/$(candidate_tag 1.1.1 "$tip")$suffix"; at; publish
  run_verify v1.1.1; refused "AC14 the candidate$suffix digest is missing" candidate
done

# ---- A2. the owner's tag vX.Y.Z, unchanged ----
release_repo() { # release_repo ID: release/v1.2 from main, two signed commits, all green, nothing tagged
  new_repo "$1"; "${S[@]}" checkout -q -b release/v1.2
  echo 1.2.0 > "$R/seed/VERSION"; cm good "release 1.2.0"; cm webflow "second commit"
  tip=$("${S[@]}" rev-parse HEAD); green "$tip"; candidates 1.2.0 "$tip"
}
release_repo own-ok; tag_signed v1.2.0; publish; run_verify v1.2.0
accepted "AC13 the owner's tag signed by an allowed signer on the tip of release/v1.2" v1.2.0 1.2.0 "$tip"
PATH="$work/nolist:$PATH" run_verify v1.2.0
refused "AC13 owner: git rev-list fails: no commit was checked"
release_repo own-light; "${S[@]}" tag v1.2.0; publish; run_verify v1.2.0; refused "AC13 owner: a lightweight tag on a release tip" "branch|hotfix|version|main|annotated|lightweight"
release_repo own-unsigned; "${S[@]}" -c tag.gpgsign=false tag -a -m release v1.2.0; publish; run_verify v1.2.0
refused "AC13 owner: an annotated tag with no signature on a release tip" "branch|hotfix|version|main"
release_repo own-other; tag_signed v1.2.0 other; publish; run_verify v1.2.0
refused "AC13 owner: a tag signed by an unlisted key on a release tip" "branch|hotfix|version|main"
release_repo own-later; tag_signed v1.2.0; cm good "a later commit"; l=$("${S[@]}" rev-parse HEAD); green "$l"; candidates 1.2.0 "$l"
publish; run_verify v1.2.0; refused "AC13 owner: not the tip of release/v1.2" release/v1.2
release_repo own-ver; tag_signed v1.2.1; publish; run_verify v1.2.1; refused "AC13 owner: the tag's version differs from VERSION" version
for n in v1.2 1.2.0 v1.2.0-rc.1 v1.2.0.1; do
  release_repo "own-name-$n"; tag_signed "$n"; publish; run_verify "$n"; refused "AC13 owner: the name $n"
done

# ---- B. chain-verify.py policy make ----
old="hotfix""-start"   # the old start's name, split so that no file names it whole
tpl="$root/.github/policy/release-policy.template.json"
pm() { # pm [ARG...]: policy make into $work/pol.json; rc and $work/pm.err
  rm -f "$work/pol.json"; pmrc=0
  python3 -I "$root/bin/chain-verify.py" policy make --template "$tpl" "$@" --out "$work/pol.json" 2> "$work/pm.err" > /dev/null || pmrc=$?
}
pm_accept() { # pm_accept NAME WANTREF ARG...
  local name=$1 want=$2; shift 2; pm "$@"
  if [ "$pmrc" = 0 ] && [ "$(jq -r .ref "$work/pol.json" 2> /dev/null)" = "$want" ]; then ok "$name -> policy ref $want"
  else bad "$name: rc=$pmrc, ref '$(jq -r .ref "$work/pol.json" 2> /dev/null)', want $want: $(head -c 200 "$work/pm.err")"; fi
}
pm_refuse() { # pm_refuse NAME ARG...
  local name=$1; shift; pm "$@"
  if [ "$pmrc" = 1 ] && [ ! -e "$work/pol.json" ] && grep -q '^refused at policy' "$work/pm.err"; then ok "$name -> refused at policy"
  else bad "$name: rc=$pmrc, stderr: $(head -c 200 "$work/pm.err")"; fi
}
pm_accept "AC15 policy make: the patch tag with its own tag ref" refs/tags/v1.2.3 --tag v1.2.3 --ref refs/tags/v1.2.3
pm_refuse "AC15 policy make: the patch tag with a lane's old start ref" --tag v1.2.3 --ref "refs/tags/$old-x-0123456789ab"
pm_refuse "AC15 policy make: the patch tag with a hotfix branch ref" --tag v1.2.3 --ref refs/heads/hotfix/x
pm_refuse "AC15 policy make: the patch tag with a plain branch ref" --tag v1.2.3 --ref refs/heads/main
pm_refuse "AC15 policy make: the patch tag with another tag's ref" --tag v1.2.3 --ref refs/tags/foo
pm_refuse "AC15 policy make: the patch tag with another version's tag ref" --tag v1.2.3 --ref refs/tags/v1.2.4
pm_missing() {
  local name=$1; shift; pm "$@"
  if [ "$pmrc" != 0 ] && [ ! -e "$work/pol.json" ] && grep -q 'required' "$work/pm.err"; then
    ok "$name -> refused, no policy"
  else bad "$name: rc=$pmrc, stderr: $(head -c 200 "$work/pm.err")"; fi
}
pm_missing "AC15 policy make: a tag alone" --tag v1.2.3
pm_missing "AC15 policy make: a tag ref alone" --ref refs/tags/v1.2.3
pm_refuse "AC15 policy make: an empty tag with the bare tag prefix" --tag "" --ref refs/tags/
pm_missing "AC15 policy make: a branch ref alone" --ref refs/heads/main
pm_refuse "AC15 policy make: a snapshot version is unchanged" --tag v0.0.0 --ref refs/tags/v0.0.0

# ---- C. the step of publish.yml that finds the Release run ----
step_run() { # step_run FILE JOB-OR-"" STEPNAME OUT: the run text of the one step of that name
  python3 -I - "$1" "$3" "$4" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
hits = [s for j in d["jobs"].values() for s in j.get("steps", []) if s.get("name") == sys.argv[2]]
if len(hits) != 1:
    sys.exit("%d steps named %r" % (len(hits), sys.argv[2]))
open(sys.argv[3], "w").write(hits[0]["run"])
PY
}
find_name="find the Release run that compared the merged commit"
if ! step_run "$root/.github/workflows/publish.yml" "" "$find_name" "$work/find.sh"; then
  bad "AC16 the find step of publish.yml could not be extracted"
else
  mkdir "$work/fbin"
  cat > "$work/fbin/gh" <<'FAKE'
#!/usr/bin/env bash
# gh run list ...: prints $RUN_JSON (what the step's --jq leaves); gh run download ID --name N --dir D: writes D/candidate.json
case "$1 $2" in
  "run list") printf '%s\n' "$RUN_JSON" ;;
  "run download") d=""; while [ $# -gt 0 ]; do [ "$1" = --dir ] && d=$2; shift; done; mkdir -p "$d"; printf '%s\n' "$CAND_JSON" > "$d/candidate.json" ;;
  *) echo "fake gh: $*" >&2; exit 99 ;;
esac
FAKE
  chmod +x "$work/fbin/gh"
  fr="$work/findrepo"; git init -q -b main "$fr"
  echo a > "$fr/a"; git -C "$fr" add -A; git -C "$fr" commit -q -m base
  git -C "$fr" checkout -q -b side; echo b > "$fr/b"; git -C "$fr" add -A; git -C "$fr" commit -q -m tagged
  tagged=$(git -C "$fr" rev-parse HEAD); git -C "$fr" checkout -q main
  git -C "$fr" merge -q --no-ff side -m merged
  find_case() { # find_case NAME RUNJSON CANDIDATE-TAG [COMMIT]: sets frc; env and output files in $work/fenv, $work/fout
    local name=$1; : > "$work/fenv"; : > "$work/fout"; rm -rf "$work/fruntmp"; mkdir "$work/fruntmp"
    frc=0
    ( cd "$fr" && PATH="$work/fbin:$PATH" GH_TOKEN=x GH_REPO=fosterstack/cache RUNNER_TEMP="$work/fruntmp" \
        GITHUB_ENV="$work/fenv" GITHUB_OUTPUT="$work/fout" RUN_JSON="$2" \
        CAND_JSON="{\"tag\":\"$3\",\"commit\":\"${4:-$tagged}\"}" bash "$work/find.sh" ) > /dev/null 2> "$work/ferr" || frc=$?
  }
  envval() { sed -n "s/^$1=//p" "$work/fenv" | head -1; }
  find_ok() { # find_ok NAME RUNJSON CANDTAG
    find_case "$1" "$2" "$3"
    if [ "$frc" = 0 ] && [ "$(envval RELEASE_REF)" = "refs/tags/$3" ] && [ "$(envval RELEASE_TAG)" = "$3" ] \
      && [ "$(envval RELEASE_RUN)" = 42 ] && [ "$(envval RELEASE_COMMIT)" = "$tagged" ] \
      && ! grep -qi hotfix "$work/fenv" "$work/fout"; then
      ok "$1 -> RELEASE_REF=refs/tags/$3, no HOTFIX line"
    else bad "$1: rc=$frc REF='$(envval RELEASE_REF)' TAG='$(envval RELEASE_TAG)' (want refs/tags/$3), env: $(tr '\n' ' ' < "$work/fenv" | head -c 200): $(head -c 200 "$work/ferr")"; fi
  }
  find_refused() { # find_refused NAME RUNJSON CANDTAG [COMMIT]
    find_case "$1" "$2" "$3" "${4:-}"
    if [ "$frc" != 0 ] && [ ! -s "$work/fenv" ] && [ ! -s "$work/fout" ]; then ok "$1 -> refused, nothing written"
    else bad "$1: rc=$frc, env '$(head -c 100 "$work/fenv")', output '$(head -c 100 "$work/fout")'"; fi
  }
  find_ok "AC16 a run of tag v1.2.3 (no event in the answer)" '{"databaseId":42,"headBranch":"v1.2.3"}' v1.2.3
  find_ok "AC16 a run of tag v1.2.3 whose event says push" '{"databaseId":42,"headBranch":"v1.2.3","event":"push"}' v1.2.3
  find_ok "AC16 a run of tag v1.2.3 whose event says workflow_dispatch: the event is ignored" \
    '{"databaseId":42,"headBranch":"v1.2.3","event":"workflow_dispatch"}' v1.2.3
  find_ok "AC16 a run of a hotfix tag v1.1.2" '{"databaseId":42,"headBranch":"v1.1.2","event":"push"}' v1.1.2
  for n in foo hotfix/x main v1.2 v1.2.3-rc1 hotfix-start-x hotfix-start-x-0123456789ab hotfix-start-fix-1-0123456789ab; do
    find_refused "AC16 a run named $n is refused" "{\"databaseId\":42,\"headBranch\":\"$n\",\"event\":\"push\"}" v1.2.3
  done
  find_refused "AC16 the candidate's tag is no vX.Y.Z" '{"databaseId":42,"headBranch":"v1.2.3"}' v1.2
  find_refused "AC16 the candidate names another commit" '{"databaseId":42,"headBranch":"v1.2.3"}' v1.2.3 ffffffffffffffffffffffffffffffffffffffff
  : > "$work/fenv"; : > "$work/fout"; frc=0
  ( cd "$fr" && PATH="$work/fbin:$PATH" GH_TOKEN=x GH_REPO=x RUNNER_TEMP="$work/fruntmp" GITHUB_ENV="$work/fenv" \
      GITHUB_OUTPUT="$work/fout" RUN_JSON="" CAND_JSON="{}" bash "$work/find.sh" ) > /dev/null 2>&1 || frc=$?
  [ "$frc" != 0 ] && ok "AC16 no successful Release run is refused" || bad "AC16 no run found: exit 0"
fi

# ---- D. the workflow text, the removed files, and the old start's name ----
python3 -I - "$root" <<'PY' > "$work/wf.out" 2>&1 || bad "D the workflow text check did not run"
import json, os, re, sys, yaml
root = sys.argv[1]
rel = yaml.safe_load(open(root + "/.github/workflows/release.yml"))
pub = yaml.safe_load(open(root + "/.github/workflows/publish.yml"))
def out(ok, msg): print(("ok   " if ok else "FAIL ") + msg)
want = {"group": "publish", "cancel-in-progress": False, "queue": "max"}
out(pub.get("concurrency") == want, "publish.yml queues every run behind the running one (%r)" % pub.get("concurrency"))
on = rel.get("on", rel.get(True))
out(on == {"push": {"tags": ["v*.*.*"]}},
    "AC1 release.yml starts on exactly the push of tags v*.*.*, no other trigger (on: %r)" % (on,))
iff = {n: j["if"] for n, j in rel["jobs"].items() if "release-merge" in str(j.get("if", ""))}
out(not iff, "AC1 no job of release.yml has an if that tests the release-merge app (%r)" % iff)
verify = rel["jobs"]["verify"]
steps = [s for s in verify["steps"] if s.get("id") == "release"]
out(len(steps) == 1, "AC13 the verify job has one step with id release")
run = steps[0].get("run", "") if steps else ""
code = [l.strip() for l in run.splitlines() if l.strip() and not l.strip().startswith("#")]
out('bash bin/release-tag-verify.sh "$GITHUB_REF_NAME"' in code, "AC13 verify passes the tag's name: %r" % code)
bad = [w for w in ("workflow_dispatch", "GITHUB_EVENT_NAME", "--hotfix", "BRANCH", "github.event") if w in run]
out(not bad, "AC13 the verify step has no event test, no --hotfix and no BRANCH (found %r)" % bad)
out("BRANCH" not in (steps[0].get("env") or {}) if steps else False, "AC13 the verify step sets no BRANCH env")
allsteps = [(n, s) for n, j in pub["jobs"].items() for s in j.get("steps", [])]
gone = ("tag-sign-prepare.sh", "tag-sign-kms.sh", "tag-sign.py", "release-tag.sh", "release_tag_signer", "hotfix-tag.object")
hit = [(n, s.get("name")) for n, s in allsteps if any(w in json.dumps(s) for w in gone)]
out(not hit, "AC16 no step of publish.yml uses the old tag signing (found %r)" % hit)
outs = [(n, k) for n, j in pub["jobs"].items() for k in (j.get("outputs") or {}) if k == "hotfix"]
out(not outs, "AC16 no job of publish.yml has an output named hotfix (%r)" % outs)
bm = [s for n, j in pub["jobs"].items() if n == "back-merge" for s in j.get("steps", [])]
push = [s.get("name") for s in bm if re.search(r"git\s+push\b.*(\btag\b|refs/tags|\$RELEASE_TAG|\bv\d)", s.get("run", ""))
        or "push" in (s.get("name") or "").lower() and "tag" in (s.get("name") or "").lower()]
out(bm and not push, "AC16 the back-merge job has steps and none pushes a tag (%r)" % push)
find = [s for _, s in allsteps if s.get("name") == "find the Release run that compared the merged commit"]
out(len(find) == 1, "AC16 publish.yml has one find step")
frun = [l for l in (find[0].get("run", "") if find else "").splitlines() if not l.strip().startswith("#")]
hit = [l for l in frun if re.search(r"\bevent\b", l)]
out(not hit, "AC16 the find step never reads the event (lines: %r)" % hit)
out(not any("HOTFIX" in l for l in frun), "AC16 the find step writes no HOTFIX line")
fetch = [s for _, s in allsteps if s.get("name") == "fetch the release tag"]
out(len(fetch) == 1 and "if" not in fetch[0], "AC16 the step 'fetch the release tag' runs for every Publish (no if)")
for f in ("bin/tag-sign-prepare.sh", "bin/tag-sign-kms.sh", "bin/tag-sign.py", "bin/release-tag.sh", ".github/policy/release_tag_signer"):
    out(not os.path.exists(root + "/" + f), "AC16 %s is gone" % f)
cs = open(root + "/.github/policy/chain-scripts.json").read()
left = [w for w in ("tag-sign-prepare.sh", "tag-sign-kms.sh", "tag-sign.py", "release-tag.sh", "release_tag_signer") if w in cs]
out(not left, "AC16 chain-scripts.json lists none of the removed files (%r)" % left)
PY
cat "$work/wf.out"
pass=$((pass + $(grep -c '^ok' "$work/wf.out")))
failn=$((failn + $(grep -c '^FAIL' "$work/wf.out")))
# the old start's name is nowhere in the code the release runs (this file names it by splitting the word)
left=$(cd "$root" && grep -rlF "$old" bin .github/workflows .github/scripts .github/policy 2> /dev/null | grep -vF "bin/hotfix-tag-test.sh")
[ -z "$left" ] && ok "AC16 no file under bin, workflows, scripts or policy names the old start" || bad "AC16 the old start's name is still in: $(echo $left)"

# ---- E. version.sh: a tag is the start, a dispatch is not ----
vr="$work/versionrepo"; git init -q -b feature/x "$vr"; echo 4.5.6 > "$vr/VERSION"; echo a > "$vr/a"
git -C "$vr" add -A; git -C "$vr" commit -q -m one; vh=$(git -C "$vr" rev-parse --short=12 HEAD)
vs() { ( cd "$vr" && env -u GITHUB_REF_NAME -u GITHUB_REF_TYPE -u GITHUB_EVENT_NAME "$@" bash "$root/.github/scripts/version.sh" 2> /dev/null ); }
for n in v1.1.2 foo main v9.9.9; do
  [ "$(vs GITHUB_REF_TYPE=tag GITHUB_REF_NAME=$n)" = 4.5.6 ] && ok "AC15 version.sh: the tag $n prints VERSION alone" ||
    bad "AC15 version.sh: the tag $n does not print VERSION alone"
done
[ "$(vs GITHUB_EVENT_NAME=workflow_dispatch GITHUB_REF_NAME=feature/x)" = "0.0.0-g$vh" ] &&
  ok "AC15 version.sh: a dispatch on feature/x follows the branch rules" || bad "AC15 version.sh: a dispatch is still a start"
vs GITHUB_EVENT_NAME=workflow_dispatch GITHUB_REF_NAME=main > /dev/null && bad "AC15 version.sh: a dispatch on main prints a version" ||
  ok "AC15 version.sh: a dispatch on main is refused"

# ---- F. tag-notes.py tag-notes: the notes of a patch release are its tag's message ----
nr="$work/notesrepo"; git init -q -b main "$nr"; echo a > "$nr/a"; git -C "$nr" add -A; git -C "$nr" commit -q -m one
N=(git -C "$nr")
notes() { # notes NAME TAG: `git cat-file tag TAG` (empty when it is no tag object) into tag-notes; nrc, $work/n.out, $work/n.err
  ( "${N[@]}" cat-file tag "$2" 2> /dev/null || true ) > "$work/n.in"
  nrc=0; python3 -I -B "$root/bin/tag-notes.py" tag-notes < "$work/n.in" > "$work/n.out" 2> "$work/n.err" || nrc=$?
}
mtag() { "${N[@]}" -c tag.gpgsign=false tag -a --cleanup=verbatim -F "$2" "$1"; }   # mtag TAG MESSAGE-FILE
printf '%s\n' "Patch release v1.1.1" "" "This patch changes only build tooling: the base image packages were refreshed." \
  "" "- no change to what the image runs" "  an indented line, kept as written" > "$work/msg-ok"
mtag v1.1.1 "$work/msg-ok"; notes ok v1.1.1
if [ "$nrc" = 0 ] && cmp -s "$work/n.out" "$work/msg-ok"; then ok "AC17 an unsigned annotated tag: its message comes out exactly"
else bad "AC17 unsigned annotated tag: rc=$nrc, stdout: $(head -c 300 "$work/n.out"), stderr: $(head -c 200 "$work/n.err")"; fi
notes_none() { # notes_none NAME: exit 1, nothing on stdout
  if [ "$nrc" = 1 ] && [ ! -s "$work/n.out" ]; then ok "$1 -> exit 1, nothing printed"
  else bad "$1: rc=$nrc, stdout: $(head -c 200 "$work/n.out")"; fi
}
"${N[@]}" -c gpg.format=ssh -c "user.signingkey=$work/keys/good" tag -s -m "release v1.2.0" v1.2.0
notes signed v1.2.0; notes_none "AC17 an ssh-signed tag"
"${N[@]}" tag v1.1.2; notes light v1.1.2
[ -s "$work/n.in" ] && bad "AC17 the lightweight tag gave cat-file output" || notes_none "AC17 a lightweight tag (empty stdin)"
for form in '<img src=x>' '[a]: http://x' 'see &#105;t'; do
  printf '%s\n' "Patch release v1.1.3" "" "$form" > "$work/msg-bad"; "${N[@]}" tag -d v1.1.3 > /dev/null 2>&1
  mtag v1.1.3 "$work/msg-bad"; notes bad v1.1.3
  # the stderr line names the line: by its text or by its number (3)
  if [ "$nrc" = 2 ] && [ ! -s "$work/n.out" ] && [ "$(wc -l < "$work/n.err")" = 1 ] \
    && { grep -qF -- "$form" "$work/n.err" || grep -q '3' "$work/n.err"; }; then ok "AC17 the line '$form' -> refused, exit 2"
  else bad "AC17 the line '$form': rc=$nrc, stdout: $(head -c 200 "$work/n.out"), stderr: $(head -c 200 "$work/n.err")"; fi
done

# ---- G. bin/nothing-to-release.sh: exit 0 only when every changed path is on the allow list ----
release_script="$root/bin/nothing-to-release.sh"
# change_repo ID: main holds code, docs and the script; origin/main is there; the branch hotfix/x is checked out
change_repo() {
  D="$work/change-$1"; git init -q -b main "$D"; G=(git -C "$D")
  mkdir -p "$D/bin" "$D/docs" "$D/cmd/server" "$D/build"
  [ -f "$release_script" ] && cp -p "$release_script" "$D/bin/"
  echo readme > "$D/README.md"; echo guide > "$D/docs/guide.md"; echo '# old script' > "$D/bin/docs-only.sh"
  echo 'package main' > "$D/cmd/server/main.go"; echo recipe > "$D/build/melange.yaml.tmpl"
  "${G[@]}" add -A; "${G[@]}" commit -q -m base
  "${G[@]}" update-ref refs/remotes/origin/main HEAD
  "${G[@]}" checkout -q -b hotfix/x
}
# the added line is a shell comment, so a changed script still runs
change() { local f; for f in "$@"; do mkdir -p "$(dirname "$D/$f")"; echo '# more' >> "$D/$f"; done; }
commit_all() { "${G[@]}" add -A; "${G[@]}" commit -q -m change; }
# run_script [RANGE]: run the script at the repository root; drc and $work/script.out
run_script() {
  drc=0
  ( cd "$D" && bash bin/nothing-to-release.sh "${1:-origin/main...HEAD}" ) > "$work/script.out" 2>&1 || drc=$?
}
no_release() { # no_release NAME
  run_script
  if [ "$drc" = 0 ]; then ok "$1 -> no release"
  else bad "$1: exit $drc, wanted 0 (no release): $(head -c 200 "$work/script.out")"; fi
}
release() { # release NAME PATH: exit 1 and the line that names PATH
  run_script
  if [ "$drc" = 1 ] && grep -qxF -- "$2 needs a release" "$work/script.out"; then ok "$1 -> $2 needs a release"
  else bad "$1: exit $drc, wanted 1 and '$2 needs a release': $(head -c 200 "$work/script.out")"; fi
}

n=0
for f in README.md SECURITY.md CONTRIBUTING.md CHANGELOG.md docs/new.md docs/deep/er/page.md "docs/two words.md" \
  docs/über.md \
  bench/run.sh requirements/requirements.yaml test-evidence/mappings.yaml tools/govulncheck/go.mod \
  build/probe/probe.go .githooks/pre-commit .gitignore .golangci.yml .grype.yaml .github/workflows/ci.yml \
  .github/agent/tests/ci-workflow-test.sh .github/dependabot.yml .github/PULL_REQUEST_TEMPLATE.md \
  .github/scripts/refresh.sh .github/scripts/refresh.py .github/scripts/create-hotfix.sh \
  cmd/server/main_test.go internal/a/b/c_test.go build/archive.json build/locks/archive-index.sha256 \
  build/locks/melange.lock build/locks/host-tools.lock build/host-tools.yaml build/melange.yaml \
  build/melange-fips.yaml bin/hotfix-tag-test.sh bin/acceptance-k8s.sh bin/check-fips.sh bin/persona-uat-agent.py \
  bin/release-merge.sh bin/analyze-egress-trace.py bin/archive-push.sh bin/chain-verify.py bin/chain_common.py \
  bin/cosign-sign.sh bin/coverage-gate.sh bin/docs-only.sh bin/grype-scan.sh bin/guide_plan_judge.py \
  bin/inspector-gate.py \
  bin/install-scanner.sh bin/layout-archive.sh bin/lock-proof.sh bin/nothing-to-release.sh \
  bin/panel.py bin/promote-plan.sh bin/rescan-statement.py bin/sealed-proof.sh bin/suite-guard.sh bin/tag-notes.py \
  bin/vendor-check.sh bin/vendor-provenance.py bin/vendor-provenance-records.py \
  bin/with-aws-token.sh bin/witness-step.sh; do
  n=$((n + 1)); change_repo "yes$n"; change "$f"; commit_all; no_release "AC1 only $f changed"
done
for f in main.go sub/README.md sub/SECURITY.md docsx/a.md README.md.sh docs.md sub/docs/a.md pkg/a_test.go \
  cmd/server/main.go internal/a/b.go go.mod go.sum vendor/modules.txt vendor/x/y_test.go .vex/a.json LICENSE VERSION \
  dependency-provenance.json build/apko.yaml build/apko-fips.yaml build/baselayout/etc/passwd build/keys/wolfi.pub \
  build/locks/apko.base.lock.json build/locks/apko-fips.base.lock.json build/locks/fips-module.txt \
  build/locks/archive-keys.sha256 build/melange.yaml.tmpl build/melange-fips.yaml.tmpl build/sealed-env.json \
  build/network-errors.txt .github/policy/a.rego .github/scripts/build.sh .github/scripts/version.sh \
  bin/build-apk.sh bin/build-apk-helper.py bin/build-baselayout-apk.sh bin/build-archives.py bin/assemble-image.sh \
  bin/apk-common.sh bin/apk_sections.py bin/apk-tool.py bin/apko-lock-check.py bin/archive-pull.sh bin/archive.py \
  bin/gen-recipes.py \
  bin/go-module-sbom.py bin/install-build-tools.sh bin/install-host-bwrap.py bin/net-probe.py bin/oci-digest.py \
  bin/vex-index.py bin/vex-forms.py bin/new-tool.sh cmd/server/über.go; do
  n=$((n + 1)); change_repo "no$n"; change "$f"; commit_all; release "AC4 only $f changed" "$f"
  change README.md docs/guide.md; commit_all; release "AC4 $f changed beside README.md and docs/" "$f"
done
change_repo all; change README.md docs/guide.md bin/check-fips.sh build/locks/melange.lock; commit_all
no_release "AC1 several listed files together"
change_repo early; change cmd/server/main.go; commit_all; change README.md; commit_all
release "AC4 code in an earlier commit of the branch, docs in the last" cmd/server/main.go
change_repo into; "${G[@]}" mv cmd/server/main.go docs/main.go; commit_all
release "AC4 a code file renamed into docs/" cmd/server/main.go
change_repo outof; "${G[@]}" mv docs/guide.md guide.md; commit_all; release "AC4 a file renamed out of docs/" guide.md
change_repo within; "${G[@]}" mv docs/guide.md docs/manual.md; commit_all; no_release "AC1 a rename within docs/"
change_repo delcode; "${G[@]}" rm -q cmd/server/main.go; commit_all
release "AC4 a code file deleted" cmd/server/main.go
change_repo deldoc; "${G[@]}" rm -q docs/guide.md; commit_all; no_release "AC1 a docs file deleted"
change_repo delold; "${G[@]}" rm -q bin/docs-only.sh; commit_all; no_release "AC1 bin/docs-only.sh deleted"
change_repo empty; run_script
[ "$drc" = 1 ] && ok "AC4 no file changed -> exit 1" || bad "AC4 no file changed: exit $drc, wanted 1"
change_repo badrange; change README.md; commit_all; run_script origin/no-such-branch...HEAD
[ "$drc" -gt 1 ] && ok "AC4 a range git cannot read -> a failure" || bad "AC4 a range git cannot read: exit $drc"
change_repo tree; change README.md; run_script HEAD
[ "$drc" = 0 ] && ok "AC1 an uncommitted docs change -> no release" || bad "AC1 an uncommitted docs change: exit $drc"
# main_moves_on: main gets a code commit after hotfix/x was cut
main_moves_on() {
  "${G[@]}" checkout -q main; change cmd/server/main.go; commit_all
  "${G[@]}" update-ref refs/remotes/origin/main HEAD; "${G[@]}" checkout -q hotfix/x
}
change_repo ahead; change README.md; commit_all; main_moves_on
no_release "AC1 main moved on with code after the branch was cut"

# ---- H. ci.yml: a hotfix that needs no release gets the check release without one ----
skip_name="let a change that needs no release skip it"
python3 -I - "$root/.github/workflows/ci.yml" "$skip_name" \
  <<'PY' > "$work/ci.out" 2>&1 || bad "H the check of ci.yml did not run"
import sys, yaml
job = yaml.safe_load(open(sys.argv[1]))["jobs"]["candidate"]
def out(ok, msg): print(("ok   " if ok else "FAIL ") + msg)
last = job["steps"][-1]
out(last.get("name") == sys.argv[2], "AC1 the last step of candidate is %r (is: %r)" % (sys.argv[2], last.get("name")))
cond = str(last.get("if", "")).replace("${{", "").replace("}}", "").strip()
out(cond == "startsWith(github.ref_name, 'hotfix/')",
    "AC4 it runs on hotfix branches only, and only when all before it passed (if: %r)" % cond)
out("continue-on-error" not in last, "AC4 its failure is not ignored")
token = str((last.get("env") or {}).get("GH_TOKEN", "")).replace(" ", "")
out(token == "${{github.token}}", "AC1 its GH_TOKEN is github.token (%r)" % token)
out((job.get("permissions") or {}).get("checks") == "write", "AC1 job candidate may write checks")
PY
cat "$work/ci.out"
pass=$((pass + $(grep -c '^ok' "$work/ci.out")))
failn=$((failn + $(grep -c '^FAIL' "$work/ci.out")))

mkdir "$work/cbin"
cat > "$work/cbin/gh" <<'FAKE'
#!/usr/bin/env bash
# records one `gh api PATH -f KEY=VALUE...` call in $GH_LOG, one line per part; GH_FAIL=1 makes it fail
echo "call $1" >> "$GH_LOG"
shift
while [ $# -gt 0 ]; do
  case "$1" in
    -f|-F|--field|--raw-field) echo "field $2" >> "$GH_LOG"; shift 2 ;;
    -X|--method) [ "$2" = POST ] || echo "method $2" >> "$GH_LOG"; shift 2 ;;
    -H|--header|-q|--jq) shift 2 ;;
    --silent) shift ;;
    *) echo "path ${1#/}" >> "$GH_LOG"; shift ;;
  esac
done
[ "${GH_FAIL:-}" != 1 ]
FAKE
chmod +x "$work/cbin/gh"

if ! step_run "$root/.github/workflows/ci.yml" "" "$skip_name" "$work/skip.sh"; then
  bad "AC1 the step '$skip_name' of ci.yml could not be extracted"
else
  run_skip() { # run_skip [GH_FAIL]: the step at the root of $D; src and $work/gh.log
    : > "$work/gh.log"; src=0
    ( cd "$D" && PATH="$work/cbin:$PATH" GH_LOG="$work/gh.log" GH_FAIL="${1:-}" GH_TOKEN=test-token-not-real \
        GITHUB_REPOSITORY=fosterstack/cache GITHUB_REF_NAME=hotfix/x GITHUB_SHA="$(git rev-parse HEAD)" \
        bash --noprofile --norc -eo pipefail "$work/skip.sh" ) > /dev/null 2> "$work/skip.err" || src=$?
  }
  sets_check() { # sets_check NAME: exit 0 and exactly one call, which creates the green check release on HEAD
    local want
    run_skip
    want=$(printf '%s\n' "call api" "path repos/fosterstack/cache/check-runs" "field name=release" \
      "field head_sha=$("${G[@]}" rev-parse HEAD)" "field status=completed" "field conclusion=success" \
      "field output[title]=no release needed" "field output[summary]=nothing customers get changed" | sort)
    if [ "$src" = 0 ] && [ "$(sort "$work/gh.log")" = "$want" ]; then ok "$1 -> the check release is set green"
    else bad "$1: rc=$src, gh: $(tr '\n' ';' < "$work/gh.log"), stderr: $(head -c 200 "$work/skip.err")"; fi
  }
  leaves_check() { # leaves_check NAME: exit 0 and no gh call
    run_skip
    if [ "$src" = 0 ] && [ ! -s "$work/gh.log" ]; then ok "$1 -> no check is set"
    else bad "$1: rc=$src, gh: $(tr '\n' ';' < "$work/gh.log"), stderr: $(head -c 200 "$work/skip.err")"; fi
  }
  change_repo step-docs; change README.md SECURITY.md docs/guide.md; commit_all; sets_check "AC1 a docs-only hotfix"
  change_repo step-tooling; change bin/check-fips.sh build/locks/melange.lock .github/workflows/ci.yml; commit_all
  sets_check "AC1 a hotfix of checks, a build-tool lock and a workflow"
  run_skip 1; [ "$src" != 0 ] && ok "AC1 a failing gh call fails the step" || bad "AC1 gh failed and the step passed"
  change_repo step-ahead; change docs/guide.md; commit_all; main_moves_on; sets_check "AC1 main moved on with code"
  change_repo step-mixed; change README.md cmd/server/main.go; commit_all; leaves_check "AC4 docs and code changed"
  change_repo step-lock; change build/locks/apko.base.lock.json; commit_all; leaves_check "AC4 an image package lock changed"
  change_repo step-rename; "${G[@]}" mv cmd/server/main.go docs/main.go; commit_all; leaves_check "AC4 code renamed into docs/"
  change_repo step-empty; leaves_check "AC4 nothing changed"
fi

# ---- I. publish.yml: a merge that needs no release publishes nothing and is still merged back ----
pub_yml="$root/.github/workflows/publish.yml"
python3 -I - "$pub_yml" <<'PY' > "$work/pub.out" 2>&1 || bad "I the check of publish.yml did not run"
import json, sys, yaml
jobs = yaml.safe_load(open(sys.argv[1]))["jobs"]
def out(ok, msg): print(("ok   " if ok else "FAIL ") + msg)

test = jobs.get("no-release", {})
sign, back = jobs["sign-and-publish"], jobs["back-merge"]
steps = test.get("steps", [])
out(list(jobs)[0] == "no-release", "AC2 no-release is the first job (%r)" % list(jobs))
out(test.get("name") == "nothing to release", "AC2 the job no-release is named nothing to release (%r)" % test.get("name"))
out(test.get("permissions") == {"contents": "read"}, "AC2 no-release may only read contents (%r)" % test.get("permissions"))
out(bool(test) and "environment" not in test and "secrets." not in json.dumps(test),
    "AC2 no-release has no environment and no secret")
out(any(str(s.get("uses", "")).startswith("actions/checkout@") and (s.get("with") or {}).get("fetch-depth") == 2
        for s in steps), "AC2 no-release checks out with fetch-depth 2")
out([s.get("name") for s in steps if s.get("id") == "test"] == ["does this change need a release"],
    "AC2 the step with id test is 'does this change need a release'")
value = str((test.get("outputs") or {}).get("no-release", "")).replace(" ", "")
out(value == "${{steps.test.outputs.no_release}}", "AC2 the job output no-release is the step's no_release (%r)" % value)

def needs(job):
    n = job.get("needs", [])
    return [n] if isinstance(n, str) else n
out(needs(sign) == ["no-release"], "AC2 sign-and-publish needs no-release (%r)" % needs(sign))
out(sorted(needs(back)) == ["no-release", "sign-and-publish"], "AC3 back-merge needs both jobs (%r)" % needs(back))

# A small reading of a GitHub `if`. success is what success() answers: false when a needed job was skipped or failed.
# GitHub puts success() in front of an `if` that calls no status function.
def runs(cond, values, success, cancelled=False):
    text = str(cond).replace("${{", "").replace("}}", "").strip() or "success()"
    if not any(f + "()" in text for f in ("success", "failure", "always", "cancelled")):
        text = "success() && (%s)" % text
    for name in sorted(values, key=len, reverse=True):
        text = text.replace(name, repr(values[name]))
    text = text.replace("!=", " <> ").replace("!", " not ").replace("<>", "!=")
    text = text.replace("&&", " and ").replace("||", " or ")
    calls = {"success": lambda: success and not cancelled, "failure": lambda: False,
             "always": lambda: True, "cancelled": lambda: cancelled, "true": True, "false": False}
    return bool(eval(text.strip(), {"__builtins__": {}}, calls))

def values(first, skip, signed="skipped"):
    tag = "v1.2.3" if signed == "success" else ""
    return {"needs.no-release.result": first, "needs.no-release.outputs.no-release": skip,
            "needs.sign-and-publish.result": signed, "needs.sign-and-publish.outputs.tag": tag, "env.RELEASE_TAG": tag}

cond = str(sign.get("if", ""))
out(not any(f in cond for f in ("always()", "cancelled()", "failure()")),
    "AC4 the if of sign-and-publish cannot outlive a failed or cancelled run (%r)" % cond)
for name, first, skip, cancelled, want in (
        ("AC4 a release is needed", "success", "false", False, True),
        ("AC2 no release", "success", "true", False, False),
        ("AC4 the first job failed with no output", "failure", "", False, False),
        ("AC4 the first job failed after its output", "failure", "false", False, False),
        ("AC4 the first job gave no output", "success", "", False, False),
        ("AC4 the run is cancelled", "success", "false", True, False)):
    got = runs(cond, values(first, skip), first == "success", cancelled)
    out(got == want, "%s: sign-and-publish runs: %s" % (name, got))

for name, first, skip, signed, cancelled, want in (
        ("AC3 no release, signing skipped", "success", "true", "skipped", False, True),
        ("AC4 a release, signing succeeded", "success", "false", "success", False, True),
        ("AC4 signing failed", "success", "false", "failure", False, False),
        ("AC4 signing was cancelled", "success", "false", "cancelled", False, False),
        ("AC4 a release is needed and signing skipped", "success", "false", "skipped", False, False),
        ("AC4 the first job failed", "failure", "", "skipped", False, False),
        ("AC4 the first job failed after saying no release", "failure", "true", "skipped", False, False),
        ("AC4 no release and the run is cancelled", "success", "true", "skipped", True, False),
        ("AC4 a release and the run is cancelled", "success", "false", "success", True, False)):
    got = runs(back.get("if", ""), values(first, skip, signed), first == "success" and signed == "success", cancelled)
    out(got == want, "%s: back-merge runs: %s" % (name, got))

kinds = {}
for s in back["steps"]:
    uses, run = str(s.get("uses", "")), str(s.get("run", ""))
    for kind, hit in (("token", "create-github-app-token@" in uses), ("checkout", "actions/checkout@" in uses),
                      ("download", "actions/download-artifact@" in uses), ("page", "release-assets.sh" in run),
                      ("merge", "release-merge.sh" in run)):
        if hit: kinds[kind] = s
out(len(kinds) == 5, "AC3 back-merge has its token, checkout, download, page and merge steps (%r)" % sorted(kinds))
for kind, step in kinds.items():
    got = runs(step.get("if", ""), values("success", "true"), True)
    want = kind not in ("download", "page")
    out(got == want, "%s no release: the %s step runs: %s" % ("AC3" if want else "AC2", kind, got))
    got = runs(step.get("if", ""), values("success", "false", "success"), True)
    out(got, "AC4 a release: the %s step runs: %s" % (kind, got))

out(str((back.get("env") or {}).get("RELEASE_TAG", "")).replace(" ", "") == "${{needs.sign-and-publish.outputs.tag}}",
    "AC3 back-merge takes RELEASE_TAG from sign-and-publish")
out(not any("no-release" in str(s.get("if", "")) for s in sign["steps"]),
    "AC2 no step of sign-and-publish tests for no release: the whole job is skipped")
PY
cat "$work/pub.out"
pass=$((pass + $(grep -c '^ok' "$work/pub.out")))
failn=$((failn + $(grep -c '^FAIL' "$work/pub.out")))

# merged_repo ID: after change_repo ID and the changes on hotfix/x, merge it into main, as GitHub does
merged_repo() {
  "${G[@]}" diff --quiet HEAD || commit_all
  "${G[@]}" checkout -q main
  "${G[@]}" merge -q --no-ff hotfix/x -m merged
}
# shallow DEPTH: the clone the job's checkout makes; D and G move to it
shallow() { git clone -q --depth "$1" "file://$D" "$D-clone"; D="$D-clone"; G=(git -C "$D"); }

if ! step_run "$pub_yml" "" "does this change need a release" "$work/test.sh" 2> /dev/null; then
  bad "AC2 the step 'does this change need a release' of publish.yml could not be extracted"
else
  run_test() { # the step at the root of $D; trc and $work/test.out
    : > "$work/test.out"; trc=0
    ( cd "$D" && GITHUB_OUTPUT="$work/test.out" bash -e "$work/test.sh" ) > /dev/null 2> "$work/test.err" || trc=$?
  }
  says() { # says NAME true|false
    run_test
    if [ "$trc" = 0 ] && [ "$(cat "$work/test.out")" = "no_release=$2" ]; then ok "$1 -> no_release=$2"
    else bad "$1: rc=$trc, output '$(cat "$work/test.out")', stderr: $(head -c 200 "$work/test.err")"; fi
  }
  fails() { # fails NAME: the step fails and writes no output
    run_test
    if [ "$trc" != 0 ] && [ ! -s "$work/test.out" ]; then ok "$1 -> the step fails, no output"
    else bad "$1: rc=$trc, output '$(cat "$work/test.out")'"; fi
  }
  change_repo pub-docs; change README.md SECURITY.md docs/guide.md; merged_repo; shallow 2; says "AC2 a docs-only merge" true
  change_repo pub-tooling; change bin/check-fips.sh build/melange.yaml; commit_all; merged_repo; shallow 2
  says "AC2 a merge of checks and a generated recipe" true
  change_repo pub-code; change cmd/server/main.go; merged_repo; shallow 2; says "AC4 a code merge" false
  change_repo pub-recipe; change build/melange.yaml.tmpl; merged_repo; shallow 2; says "AC4 a recipe template merge" false
  change_repo pub-mixed; change cmd/server/main.go; commit_all; change README.md; merged_repo; shallow 2
  says "AC4 code and docs in one merge" false
  change_repo pub-rename; "${G[@]}" mv cmd/server/main.go docs/main.go; merged_repo; shallow 2
  says "AC4 code renamed into docs/" false
  # only what the merge brought to main counts, not what main already had
  change_repo pub-ahead; change docs/guide.md; commit_all; main_moves_on; merged_repo; shallow 2
  says "AC2 main moved on with code before a docs-only merge" true
  change_repo pub-range; change README.md; merged_repo; shallow 1; fails "AC4 the previous main is not there"
  change_repo pub-noscript; change README.md; merged_repo; rm -f "$D/bin/nothing-to-release.sh"
  fails "AC4 bin/nothing-to-release.sh is missing"
  change_repo pub-error; change README.md; merged_repo
  printf '#!/usr/bin/env bash\nexit 2\n' > "$D/bin/nothing-to-release.sh"
  fails "AC4 bin/nothing-to-release.sh ends with an error"
fi

# the merge step: the one step of back-merge that runs release-merge.sh, with a stub in its place
if ! python3 -I - "$pub_yml" "$work/merge.sh" <<'PY' 2> /dev/null
import sys, yaml
steps = yaml.safe_load(open(sys.argv[1]))["jobs"]["back-merge"]["steps"]
[run] = [s["run"] for s in steps if "release-merge.sh" in s.get("run", "")]
open(sys.argv[2], "w").write(run)
PY
then
  bad "AC3 the merge step of publish.yml could not be extracted"
else
  change_repo pub-merge; echo 1.2.3 > "$D/VERSION"; change docs/guide.md; merged_repo
  printf '#!/usr/bin/env bash\necho "$@" >> "$MERGE_LOG"\n[ "${MERGE_FAIL:-}" != 1 ]\n' > "$D/bin/release-merge.sh"
  chmod +x "$D/bin/release-merge.sh"
  run_merge() { # run_merge RELEASE_TAG [MERGE_FAIL]: mrc and $work/merge.log
    : > "$work/merge.log"; mrc=0
    ( cd "$D" && RELEASE_TAG="$1" MERGE_FAIL="${2:-}" MERGE_LOG="$work/merge.log" GH_TOKEN=test-token-not-real \
        bash -e "$work/merge.sh" ) > /dev/null 2> "$work/merge.err" || mrc=$?
  }
  merges() { # merges NAME RELEASE_TAG WANTED: release-merge.sh is called once, with WANTED
    run_merge "$2"
    if [ "$mrc" = 0 ] && [ "$(cat "$work/merge.log")" = "$3" ]; then ok "$1 -> release-merge.sh $3"
    else bad "$1: rc=$mrc, called with '$(cat "$work/merge.log")', stderr: $(head -c 200 "$work/merge.err")"; fi
  }
  merges "AC3 no release, no release tag: the tag is v plus VERSION" "" v1.2.3
  merges "AC4 a release: its own tag is merged back" v9.9.9 v9.9.9
  run_merge "" 1; [ "$mrc" != 0 ] && ok "AC3 a failing merge fails the step" || bad "AC3 release-merge.sh failed and the step passed"
fi

mkdir "$work/tools" "$work/nols"
cp "$root/.github/scripts/create-hotfix.sh" "$root/.github/scripts/version.sh" "$work/tools/"
printf '#!/bin/sh\nexit 0\n' > "$work/tools/refresh.sh"
printf '#!/bin/sh\n[ "$1" != ls-remote ] || exit 128\nexec %s "$@"\n' "$(command -v git)" > "$work/nols/git"
chmod +x "$work/tools/refresh.sh" "$work/nols/git"
hf_repo() {
  new_repo "$1"
  printf -- "$2" > "$R/seed/VERSION"; "${S[@]}" commit -q -am version --allow-empty; "${S[@]}" push -q origin main
  git clone -q "$R/origin.git" "$R/clone"
}
hf() {
  rc=0
  ( cd "$R/clone" && PATH="${1:+$1:}$PATH" bash "$work/tools/create-hotfix.sh" x "$R/wt" ) \
    > "$R/out" 2> "$R/err" || rc=$?
}
hf_makes() {
  if [ "$rc" = 0 ] && [ "$(cat "$R/wt/VERSION")" = "$2" ] && [ "$(cat "$R/out")" = "$R/wt"$'\n'"$2" ]
  then ok "$1"; else bad "$1: rc=$rc, wanted $2, printed '$(tr '\n' ' ' < "$R/out")' $(head -c 200 "$R/err")"; fi
}
hf_refuses() {
  if [ "$rc" != 0 ] && { [ -z "$2" ] || [ "$rc" = "$2" ]; } && [ ! -e "$R/wt" ] &&
     ! git -C "$R/clone" rev-parse -q --verify refs/heads/hotfix/x > /dev/null
  then ok "$1"; else bad "$1: rc=$rc, or the worktree or the branch is left"; fi
}
hf_repo hf-none '1.1.0\n'; hf; hf_makes "create-hotfix: no tag, main's patch plus one" 1.1.1
hf_repo hf-left '1.1.0\n'
for t in v1.1.1 v1.1.2 v1.1.7-rc1 v1.2.9 v2.1.9; do "${S[@]}" tag "$t"; done
"${S[@]}" push -q origin --tags; hf; hf_makes "create-hotfix: the number is above a left-over tag" 1.1.3
hf_repo hf-bad '1.1\n'; hf; hf_refuses "create-hotfix: a bad VERSION on main exits 2 and leaves nothing" 2
hf_repo hf-two '1.1.0\n\n'; hf; hf_refuses "create-hotfix: a second VERSION line exits 2 and leaves nothing" 2
hf_repo hf-nols '1.1.0\n'; hf "$work/nols"; hf_refuses "create-hotfix: unreadable tags fail and leave nothing" ""

echo "hotfix-tag: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
