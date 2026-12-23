#!/usr/bin/env bash
# proves: REQ-REL-017-AC1, REQ-REL-018-AC1, REQ-REL-018-AC3, REQ-REL-018-AC13, REQ-REL-018-AC14, REQ-REL-018-AC15, REQ-REL-018-AC16, REQ-REL-018-AC17, REQ-REL-019-AC1, REQ-REL-019-AC4
# A hotfix is released by a pushed tag vX.Y.Z that nobody signed (REQ-REL-018); the owner's signed tag is unchanged.
#  A bin/release-tag-verify.sh TAG: the unsigned hotfix tag (b) and the owner's signed tag (a), then the commit checks
#    (real throwaway origin, signed commits, fake gh and skopeo on PATH; nothing touches the network).
#  B bin/chain-verify.py policy make: which ref a patch tag accepts.
#  C the step of publish.yml that finds the Release run: run for real against a stub gh.
#  D the workflow text as parsed YAML, the removed files, and no text of the old start anywhere.
#  E version.sh: a tag is the start, a dispatch is not.
#  F bin/tag-notes.py tag-notes: the release notes from `git cat-file tag` of an unsigned annotated tag.
#  G bin/docs-only.sh RANGE: which changes are docs only (real throwaway repositories).
#  H the last step of ci.yml's candidate job, which sets the check `release` for a docs-only hotfix (stub gh).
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

hotfix_repo good; at; publish; run_verify v1.1.1
accepted "AC14 an annotated unsigned tag on the newest commit of hotfix/x, all green" v1.1.1 1.1.1 "$tip"
grep -qF "commits/$tip/check-runs" "$FIX/calls.log" && ok "AC14 gh was asked for the check runs of the tagged commit" ||
  bad "AC14 gh was not asked for the check runs of $tip"
grep -qF "docker://ghcr.io/fosterstack/cache-candidates:1.1.1-g$hex-fips" "$FIX/calls.log" &&
  ok "AC14 skopeo was asked for the fips candidate of the commit" || bad "AC14 skopeo was not asked for the fips candidate"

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
pm_accept "AC15 policy make: tag alone is unchanged" refs/tags/v1.2.3 --tag v1.2.3
pm_accept "AC15 policy make: a tag ref alone is unchanged" refs/tags/v1.2.3 --ref refs/tags/v1.2.3
pm_refuse "AC15 policy make: a branch ref alone is unchanged" --ref refs/heads/main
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
python3 -I - "$root" <<'PY' > "$work/wf.out" 2>&1
import json, os, re, sys, yaml
root = sys.argv[1]
rel = yaml.safe_load(open(root + "/.github/workflows/release.yml"))
pub = yaml.safe_load(open(root + "/.github/workflows/publish.yml"))
def out(ok, msg): print(("ok   " if ok else "FAIL ") + msg)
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
grep -q '^Traceback' "$work/wf.out" && { bad "D the workflow text check did not run"; }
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

# ---- G. bin/docs-only.sh: exit 0 only when every changed path is README.md, SECURITY.md or under docs/ ----
docs_script="$root/bin/docs-only.sh"
# docs_repo ID: main holds code, docs and the script; origin/main is there; the branch hotfix/x is checked out
docs_repo() {
  D="$work/docs-$1"; git init -q -b main "$D"; G=(git -C "$D")
  mkdir -p "$D/bin" "$D/docs" "$D/sub"
  [ -f "$docs_script" ] && cp -p "$docs_script" "$D/bin/"
  echo readme > "$D/README.md"; echo security > "$D/SECURITY.md"; echo guide > "$D/docs/guide.md"
  echo 'package main' > "$D/main.go"; echo 'package sub' > "$D/sub/code.go"
  "${G[@]}" add -A; "${G[@]}" commit -q -m base
  "${G[@]}" update-ref refs/remotes/origin/main HEAD
  "${G[@]}" checkout -q -b hotfix/x
}
change() { local f; for f in "$@"; do mkdir -p "$(dirname "$D/$f")"; echo more >> "$D/$f"; done; }
commit_all() { "${G[@]}" add -A; "${G[@]}" commit -q -m change; }
# docs_case NAME yes|no [RANGE]: run the script at the repository root
docs_case() {
  local drc=0
  [ -f "$docs_script" ] || { bad "$1: bin/docs-only.sh is missing"; return; }
  ( cd "$D" && bin/docs-only.sh "${3:-origin/main...HEAD}" ) > /dev/null 2>&1 || drc=$?
  if { [ "$2" = yes ] && [ "$drc" = 0 ]; } || { [ "$2" = no ] && [ "$drc" != 0 ]; }; then ok "$1 -> docs only: $2"
  else bad "$1: exit $drc, wanted docs only: $2"; fi
}

n=0
for f in README.md SECURITY.md docs/guide.md docs/new.md docs/deep/er/page.md "docs/two words.md"; do
  n=$((n + 1)); docs_repo "yes$n"; change "$f"; commit_all; docs_case "AC1 only $f changed" yes
done
docs_repo all; change README.md SECURITY.md docs/guide.md; commit_all; docs_case "AC1 all three kinds together" yes
for f in main.go sub/README.md sub/SECURITY.md docsx/a.md README.md.sh SECURITY.md.sh sub/docs/a.md docs.md; do
  n=$((n + 1)); docs_repo "no$n"; change "$f"; commit_all; docs_case "AC4 only $f changed" no
  change README.md docs/guide.md; commit_all; docs_case "AC4 $f changed beside README.md and docs/" no
done
docs_repo early; change main.go; commit_all; change README.md; commit_all
docs_case "AC4 code in an earlier commit of the branch, docs in the last" no
docs_repo into; "${G[@]}" mv main.go docs/main.go; commit_all; docs_case "AC4 a code file renamed into docs/" no
docs_repo outof; "${G[@]}" mv docs/guide.md guide.md; commit_all; docs_case "AC4 a file renamed out of docs/" no
docs_repo within; "${G[@]}" mv docs/guide.md docs/manual.md; commit_all; docs_case "AC1 a rename within docs/" yes
docs_repo delcode; "${G[@]}" rm -q main.go; commit_all; docs_case "AC4 a code file deleted" no
docs_repo deldoc; "${G[@]}" rm -q docs/guide.md; commit_all; docs_case "AC1 a docs file deleted" yes
docs_repo empty; docs_case "AC4 no file changed" no
docs_repo badrange; change README.md; commit_all; docs_case "AC4 a range git cannot read" no origin/no-such-branch...HEAD
# main_moves_on: main gets a code commit after hotfix/x was cut
main_moves_on() {
  "${G[@]}" checkout -q main; change main.go; commit_all
  "${G[@]}" update-ref refs/remotes/origin/main HEAD; "${G[@]}" checkout -q hotfix/x
}
docs_repo ahead; change README.md; commit_all; main_moves_on
docs_case "AC1 main moved on with code after the branch was cut" yes

# ---- H. ci.yml: a docs-only hotfix gets the check release without a release ----
skip_name="let a docs-only hotfix skip the release"
python3 -I - "$root/.github/workflows/ci.yml" "$skip_name" <<'PY' > "$work/ci.out" 2>&1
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
grep -q '^Traceback' "$work/ci.out" && bad "H the check of ci.yml did not run"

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
      "field output[title]=docs only" "field output[summary]=docs only, no release needed" | sort)
    if [ "$src" = 0 ] && [ "$(sort "$work/gh.log")" = "$want" ]; then ok "$1 -> the check release is set green"
    else bad "$1: rc=$src, gh: $(tr '\n' ';' < "$work/gh.log"), stderr: $(head -c 200 "$work/skip.err")"; fi
  }
  leaves_check() { # leaves_check NAME: exit 0 and no gh call
    run_skip
    if [ "$src" = 0 ] && [ ! -s "$work/gh.log" ]; then ok "$1 -> no check is set"
    else bad "$1: rc=$src, gh: $(tr '\n' ';' < "$work/gh.log"), stderr: $(head -c 200 "$work/skip.err")"; fi
  }
  docs_repo step-docs; change README.md SECURITY.md docs/guide.md; commit_all; sets_check "AC1 a docs-only hotfix"
  run_skip 1; [ "$src" != 0 ] && ok "AC1 a failing gh call fails the step" || bad "AC1 gh failed and the step passed"
  docs_repo step-ahead; change docs/guide.md; commit_all; main_moves_on; sets_check "AC1 main moved on with code"
  docs_repo step-mixed; change README.md main.go; commit_all; leaves_check "AC4 docs and code changed"
  docs_repo step-rename; "${G[@]}" mv main.go docs/main.go; commit_all; leaves_check "AC4 code renamed into docs/"
  docs_repo step-empty; leaves_check "AC4 nothing changed"
fi

echo "hotfix-tag: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
