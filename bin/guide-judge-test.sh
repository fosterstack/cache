#!/usr/bin/env bash
# proves: REQ-CHAIN-006-AC7, REQ-CHAIN-007-AC14 — Check and Release judge a guide command with ONE judge module
# (bin/guide_plan_judge.py, imported by bin/check-guide-plan.py and bin/release-postverify.py): the same plan gets
# the same verdict from both scripts. Black box: a one-command plan in, accept or refuse out. Check reads the plan
# as a guide plus its cannot-run list; Release reads the list alone and stops at its first step after the judge
# ("release-published/ is not a directory"), so reaching that step is its accept.
# Rule 79 (Oct 10): a command whose subject is a FILE and that Check cannot run is run by Release's postverify on the
# staged copy (release-published/), never listed: the cannot-run list keeps image-reference commands only. Release
# reads the guide (docs/verify-release.md, as Check does) as well as the list.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d -t guide-judge.XXXXXX); trap 'rm -rf "$work"' EXIT
pass=0; failn=0
ok()  { pass=$((pass+1)); echo "PASS $1"; }
bad() { failn=$((failn+1)); echo "FAIL $1 -> $2"; }
# The cannot-run list's judge (REQ-CHAIN-006-AC7): the list is JSON rows {command, reason}, each a verify form that the shared judge accepts and
# that names an image reference, and each is in the guide. Written to a file in the scratch folder; the tests below run it in a scratch tree.
cat > "$work/guidelist.py" <<'PY'
import json, os, re, shlex, sys
sys.path.insert(0, os.environ["GUIDE_JUDGE_BIN"])
import guide_plan_judge


def verify_form(c):
    """Every pipe segment (split outside single and double quotes, a backslash making the next character literal outside single quotes) starts with
    the words of a verify form or jq, compared whole: the rule bin/check-guide-plan.py applies at run time."""
    segs, cur, quote, i = [], "", None, 0
    while i < len(c):
        ch = c[i]
        if quote == "'":
            if ch == "'":
                quote = None
        elif quote == '"':
            if ch == "\\" and i + 1 < len(c):
                cur += ch; i += 1; ch = c[i]
            elif ch == '"':
                quote = None
        elif ch == "\\" and i + 1 < len(c):
            cur += ch; i += 1; ch = c[i]
        elif ch in "'\"":
            quote = ch
        elif ch == "|":
            segs.append(cur); cur = ""; i += 1
            continue
        cur += ch; i += 1
    if quote:
        return False
    segs.append(cur)
    for seg in segs:
        try:
            w = shlex.split(seg)
        except ValueError:
            return False
        if not (w[:1] == ["jq"] or w[:2] == ["cosign", "verify"]
                or w[:2] in (["cosign", "verify-attestation"], ["cosign", "verify-blob"], ["cosign", "verify-blob-attestation"])):
            return False
    return True


def guidelist(guide):
    """REQ-CHAIN-006-AC7, rule 79 (amended Oct 10): the guide exists and its cannot-run list (GUIDE minus .md, plus .cannot-run.json) is
    the one exact-text list Release's post-publish step reads: JSON, rows exactly {command, reason}, no duplicate, each command in the
    guide and a verify form. A valid list satisfies AC7 (the listed commands run right after publishing)."""
    if not os.path.exists(guide):
        return ["the customer guide %s does not exist (rule 79 cannot be satisfied without it)" % guide]
    lp = guide[:-3] + ".cannot-run.json" if guide.endswith(".md") else guide + ".cannot-run.json"
    if not os.path.exists(lp):
        return []
    try:
        rows = json.load(open(lp))
    except ValueError as e:
        return ["the cannot-run list %s is not JSON: %s" % (lp, e)]
    if not isinstance(rows, list):
        return ["the cannot-run list %s is not a list" % lp]
    text = open(guide).read().replace("\\\n", " ")
    text = re.sub(r"[ \t]+", " ", text)
    bad, seen = [], set()
    for r in rows:
        if not (isinstance(r, dict) and set(r) == {"command", "reason"} and isinstance(r["command"], str) and isinstance(r["reason"], str)
                and r["command"].strip() and r["reason"].strip()):
            bad.append("a cannot-run entry must be exactly {command, reason}, both non-empty (a reason is required): %r" % (r,))
            continue
        c = r["command"]
        if c in seen:
            bad.append("the cannot-run list names `%s` twice" % c)
        seen.add(c)
        if not verify_form(c):
            bad.append("the cannot-run entry `%s` is not a verify form" % c)
        else:
            segs, _, why = guide_plan_judge.judge(c)
            if why:
                bad.append("the cannot-run entry `%s` is refused by the shared judge: %s" % (c, why))
            elif not guide_plan_judge.image_subject(segs):
                bad.append("the cannot-run entry `%s` is not an image-reference command: a file command is run by "
                           "postverify before publishing, never listed" % c)
        if re.sub(r"[ \t]+", " ", c) not in text:
            bad.append("the cannot-run entry `%s` is not in the guide" % c)
    return bad


bad = guidelist(sys.argv[1])
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
export GUIDE_JUDGE_BIN="$root/bin"
A=$(printf 'a%.0s' $(seq 64))

# tree: a scratch tree with the real bin/ and policy files and the plan's one command listed (listed=0: not listed)
tree() {
  local t; t=$(mktemp -d "$work/t.XXXXXX")
  ln -s "$root/bin" "$t/bin"; ln -s "$root/.github" "$t/.github"
  mkdir "$t/docs" "$t/witness-build" "$t/build" "$t/build/keys"
  # ROW 3: Check takes release.rsa.pub from build/keys/ of the tagged checkout; NOROOTKEY=1 leaves the loose copy out, so only that file is there
  touch "$t/build/keys/release.rsa.pub"
  # Check holds the candidate's release.rsa.pub and provenance.bundle.json (finding 3; rule 79): present by default, NOFILES=1 leaves them out
  if [ "${NOFILES:-0}" != 1 ]; then touch "$t/release.rsa.pub" "$t/provenance.bundle.json" "$t/b.json" "$t/x.txt" "$t/f.json"; fi
  if [ "${NOROOTKEY:-0}" = 1 ]; then rm -f "$t/release.rsa.pub"; fi
  if [ "${NOPROV:-0}" = 1 ]; then rm -f "$t/provenance.bundle.json"; fi
  printf '{"image-production":"sha256:%s","image-fips":"sha256:%s"}\n' "$A" "$A" > "$t/witness-build/digests.json"
  printf '%s\n' '- `<IMAGE_REF>`: the image' '- `<IMAGE_REF_FIPS>`: the fips image' '- `<TAG>`: the tag' \
    '- `<RELEASE_KEY>`: the key' '```sh' "$1" '```' > "$t/docs/verify-release.md"
  if [ "${2:-1}" = 1 ]; then
    python3 -c 'import json,sys; print(json.dumps([{"command": sys.argv[1], "reason": "needs a registry"}]))' "$1" \
      > "$t/docs/verify-release.cannot-run.json"
  else echo '[]' > "$t/docs/verify-release.cannot-run.json"; fi
  echo "$t"
}
# check_says / release_says: accept or refuse (a crash is neither: it is reported as the verdict "crash")
check_says() {
  local t=$1 tag=${2:-v0.3.0} out rc=0
  out=$(cd "$t" && TAG=$tag python3 -I bin/check-guide-plan.py docs/verify-release.md \
    docs/verify-release.cannot-run.json "sha256:$A" plan.json "sha256:$A" 2>&1) || rc=$?
  printf '%s' "$out" > "$work/last"
  case $out in *Traceback*) echo crash;; *) [ $rc = 0 ] && echo accept || echo refuse;; esac
}
release_says() {
  local t=$1 tag=${2:-v0.3.0} out rc=0
  out=$(cd "$t" && GITHUB_REF_NAME=$tag GITHUB_REPOSITORY=fosterstack/cache python3 -I bin/release-postverify.py 2>&1) || rc=$?
  case $out in *Traceback*) echo crash;; *"is not a directory"*) echo accept;; *) echo refuse;; esac
}
# both NAME WANT COMMAND [listed]: each script, same plan, must say WANT
both() {
  local name=$1 want=$2 t v
  t=$(tree "$3" "${4:-1}"); v=$(check_says "$t")
  [ "$v" = "$want" ] && ok "check-guide-plan: $name ($want)" || bad "check-guide-plan: $name" "wanted $want, got $v"
  if [ "${4:-1}" = 1 ]; then
    v=$(release_says "$t")
    [ "$v" = "$want" ] && ok "release-postverify: $name ($want)" || bad "release-postverify: $name" "wanted $want, got $v"
  fi
}
K="--key release.rsa.pub"
B="--bundle b.json"

# the shared module is imported by both scripts (name assumed: bin/guide_plan_judge.py)
for s in check-guide-plan release-postverify; do
  grep -q 'guide_plan_judge' "$root/bin/$s.py" && ok "$s names the shared judge guide_plan_judge" \
    || bad "$s names the shared judge guide_plan_judge" "not found"
done
[ -f "$root/bin/guide_plan_judge.py" ] && ok "bin/guide_plan_judge.py exists" || bad "bin/guide_plan_judge.py exists" "missing"

# rows 37, 42: baselines the judge keeps accepting
both "plain image verify" accept "cosign verify <IMAGE_REF> $K"
both "attestation piped to a closed-grammar jq filter on stdin" accept \
  "cosign verify-attestation $K --type https://slsa.dev/provenance/v1 <IMAGE_REF> | jq -e '.payload'"
# a file subject is never listed: unlisted, Check plans it for postverify and accepts
both "check-claims=false on verify-blob-attestation" accept "cosign verify-blob-attestation $K $B --check-claims=false x.txt" 0

# row 37: shlex reads a # inside a word as a comment
both "a # inside a word" refuse "cosign verify-blob $K $B a#b"
both "a # inside a word, after a pipe" refuse "cosign verify-blob $K $B x.txt | jq -e '.ok' a#b"

# row 38: a jq segment of a verify pipe gets the closed jq grammar: no file operand, no file-reading option
V="cosign verify-blob $K $B x.txt"
both "jq with a file operand" refuse "$V | jq -e '.ok' f.json"
both "jq with --rawfile" refuse "$V | jq -e --rawfile a f.json '.ok'"
both "jq with --slurpfile" refuse "$V | jq -e --slurpfile a f.json '.ok'"
both "jq with -f" refuse "$V | jq -f prog.jq"
both "jq with --from-file" refuse "$V | jq --from-file prog.jq"
both "jq filter on stdin" accept "$V | jq -e '.ok'" 0

# row 39: a quoted or backslash-escaped operator character is refused
for q in "'a|b'" 'a\|b' '"a|b"' "'a;b'" "'a&b'" "'a>b'" 'a\;b' 'a\>b'; do
  both "an operator character in a value: $q" refuse "cosign verify <IMAGE_REF> $K --type $q"
done

# row 40: one judge for every command; <RELEASE_KEY> is accepted nowhere
both "--key <RELEASE_KEY>" refuse "cosign verify-blob --key <RELEASE_KEY> $B x.txt"
both "--key=<RELEASE_KEY>" refuse "cosign verify <IMAGE_REF> --key=<RELEASE_KEY>"
# an unlisted command runs at Check, and Check judges it with the same key and flag rules (no listed-only check)
touch "$work/fx.pub"
t=$(tree "cosign verify-blob --key fx.pub $B x.txt" 0); touch "$t/fx.pub" "$t/b.json" "$t/x.txt"
v=$(check_says "$t"); [ "$v" = refuse ] && ok "check-guide-plan: an unlisted command with another key file (refuse)" \
  || bad "check-guide-plan: an unlisted command with another key file" "got $v"
t=$(tree "cosign verify-blob $K $B --insecure-ignore-tlog=true x.txt" 0); touch "$t/release.rsa.pub" "$t/b.json" "$t/x.txt"
v=$(check_says "$t"); [ "$v" = refuse ] && ok "check-guide-plan: an unlisted command with a flag outside the set (refuse)" \
  || bad "check-guide-plan: an unlisted command with a flag outside the set" "got $v"
t=$(tree "cosign verify-blob $K $B x.txt" 0); touch "$t/release.rsa.pub" "$t/b.json" "$t/x.txt"
v=$(check_says "$t"); [ "$v" = accept ] && ok "check-guide-plan: an unlisted runnable command in the closed set (accept)" \
  || bad "check-guide-plan: an unlisted runnable command in the closed set" "got $v"

# row 41: a literal repository that is an image reference (a movable tag) is refused
both "fosterstack/cache:TAG" refuse "cosign verify fosterstack/cache:TAG $K"
both "localhost:5000/x" refuse "cosign verify localhost:5000/x $K"
both "ghcr.io/fosterstack/cache:v0.3.0" refuse "cosign verify ghcr.io/fosterstack/cache:v0.3.0 $K"
both "oci://ghcr.io/fosterstack/cache:latest" refuse "cosign verify oci://ghcr.io/fosterstack/cache:latest $K"

# row 42: --check-claims=false unties a signature from the digest: only verify-blob-attestation may carry it
both "check-claims=false on verify" refuse "cosign verify <IMAGE_REF> $K --check-claims=false"
both "check-claims=false on verify-attestation" refuse \
  "cosign verify-attestation $K --type slsa <IMAGE_REF> --check-claims=false"
both "check-claims=false on verify-blob" refuse "cosign verify-blob $K $B --check-claims=false x.txt"
both "check-claims=false on a later segment of a pipe" refuse \
  "cosign verify-blob-attestation $K $B x.txt | jq -e '.ok'; cosign verify <IMAGE_REF> $K --check-claims=false"

# rows 58, 62: a tag value is matched whole (a trailing newline is refused); the release-candidate form is -rcN
NL=$'v0.3.0\n'
t=$(tree "cosign verify-blob $K --bundle <TAG> <TAG>" 0)
touch "$t/release.rsa.pub" "$t/v0.3.0" "$t/$NL" "$t/v0.3.0-rc1" "$t/v0.3.0-rc.1"
for pair in "v0.3.0:accept" "$NL:refuse" "v0.3.0-rc1:accept" "v0.3.0-rc.1:refuse"; do
  tag=${pair%:*}; want=${pair##*:}; v=$(check_says "$t" "$tag")
  [ "$v" = "$want" ] && ok "check-guide-plan: <TAG> value ${tag@Q} ($want)" \
    || bad "check-guide-plan: <TAG> value ${tag@Q}" "wanted $want, got $v"
done
t=$(tree "cosign verify <IMAGE_REF> $K")
for tag in "$NL" "v0.3.0-rc.1"; do
  v=$(release_says "$t" "$tag")
  [ "$v" = refuse ] && ok "release-postverify: tag ${tag@Q} (refuse)" || bad "release-postverify: tag ${tag@Q}" "got $v"
done
v=$(release_says "$t" v0.3.0); [ "$v" = accept ] && ok "release-postverify: tag v0.3.0 (accept)" \
  || bad "release-postverify: tag v0.3.0" "got $v"

# ---- rule 79: a file-subject command is run by postverify before publishing, an image reference needs the list ----
# setlist TREE COMMAND...: the cannot-run list of the tree holds exactly these commands
setlist() {
  local t=$1; shift
  python3 -c 'import json,sys; print(json.dumps([{"command": c, "reason": "needs a registry"} for c in sys.argv[1:]]))' "$@" \
    > "$t/docs/verify-release.cannot-run.json"
}
# plan_says TREE: every row of plan.json is run null with the postverify reason
plan_says() {
  jq -e -s 'length > 0 and all(.[]; .run == null and (.reason | contains("run by postverify before publishing")))' \
    "$1/plan.json" > /dev/null 2>&1 && echo yes || echo no
}
# finding 3 (AC7, guide line 35): Check runs EVERY file command against the candidate and checks the result; the operands are present,
# so the row is planned to run (run set, never "not-run", never postverify's reason)
plan_runs() { # plan_runs TREE: every row has a non-null run and no reason
  jq -e -s 'length > 0 and all(.[]; .run != null and .reason == null)' "$1/plan.json" > /dev/null 2>&1 && echo yes || echo no
}
for c in "cosign verify-blob $K $B x.txt" \
         "cosign verify-blob-attestation $K $B --check-claims=false x.txt" \
         "jq -e '.ok' f.json" \
         "cosign verify-blob $K $B x.txt | jq -e '.ok'" \
         "cosign verify-blob-attestation $K --bundle provenance.bundle.json --check-claims=false x.txt" \
         "jq -e '.ok' provenance.bundle.json"; do
  t=$(tree "$c" 0); v=$(check_says "$t")
  [ "$v" = accept ] && ok "check-guide-plan: unlisted file command, operands present (accept): ${c:0:50}" \
    || bad "check-guide-plan: unlisted file command, operands present: ${c:0:50}" "got $v: $(head -c 120 "$work/last")"
  [ "$(plan_runs "$t")" = yes ] && ok "check-guide-plan: its plan row is run (a command to execute), not not-run: ${c:0:50}" \
    || bad "check-guide-plan: plan row of ${c:0:50} must carry a run and no reason" "$(head -c 200 "$t/plan.json" 2>&1)"
done
# a missing operand FAILS (never a passing not-run row, never left to postverify), naming the file
for pair in "cosign verify-blob $K $B x.txt:release.rsa.pub" \
            "cosign verify-blob $K $B x.txt:x.txt"; do
  c=${pair%:*}; file=${pair##*:}
  # ROW 3: the provenance.bundle.json commands are release-apks's (Check does not hold the file: cases below); the key is also taken from build/keys/
  t=$(tree "$c" 0); rm -f "$t/$file"; [ "$file" != release.rsa.pub ] || rm -f "$t/build/keys/release.rsa.pub"
  v=$(check_says "$t")
  [ "$v" = refuse ] && [[ $(cat "$work/last") == *"$file"* ]] && ok "check-guide-plan: a missing operand fails naming it: $file (${c:0:40})" \
    || bad "check-guide-plan: missing operand $file of ${c:0:40} must fail naming it" "got $v: $(head -c 160 "$work/last")"
  [ ! -s "$t/plan.json" ] || [ "$(jq -s 'any(.[]; .run == null)' "$t/plan.json" 2>/dev/null)" != true ] \
    && ok "check-guide-plan: no passing not-run row for the missing $file" \
    || bad "check-guide-plan: a not-run row was planned for the missing $file" "$(head -c 200 "$t/plan.json")"
done
# ROW 3: the plan NAMES the place of each command: check, release-apks or postverify (release-verify is not a place). place_is TREE COMMAND PLACE
place_is() { jq -e -s --arg c "$2" --arg p "$3" 'any(.[]; .command == $c and .place == $p)' "$1/plan.json" > /dev/null 2>&1 && echo yes || echo no; }
for c in "cosign verify-blob $K $B x.txt" "cosign verify-blob-attestation $K $B --check-claims=false x.txt" "jq -e '.ok' f.json"; do
  t=$(tree "$c" 0); check_says "$t" > /dev/null
  [ "$(place_is "$t" "$c" check)" = yes ] && ok "ROW3 place: a file command before publish is placed in check: ${c:0:50}" \
    || bad "ROW3 place: ${c:0:50} must be placed in check" "$(head -c 200 "$t/plan.json" 2>&1)"
done
PC="cosign verify-blob-attestation --key release.rsa.pub --bundle provenance.bundle.json --type https://slsa.dev/provenance/v1 --check-claims=false"
PJ="jq -e '.ok' provenance.bundle.json"
for c in "$PC" "$PJ"; do
  t=$(NOPROV=1 tree "$c" 0); v=$(check_says "$t")
  [ "$v" = accept ] && ok "ROW3 a provenance.bundle.json command is accepted by Check without the file (it runs in release-apks, before publish): ${c:0:50}" \
    || bad "ROW3 provenance command without the file at Check: ${c:0:50}" "got $v: $(head -c 160 "$work/last")"
  [ "$(place_is "$t" "$c" release-apks)" = yes ] && ok "ROW3 place: a provenance.bundle.json command is placed in release-apks: ${c:0:50}" \
    || bad "ROW3 place: ${c:0:50} must be placed in release-apks" "$(head -c 200 "$t/plan.json" 2>&1)"
done
t=$(NOPROV=1 tree "$PC" 0); printf '%s\n' '```sh' "$PJ" '```' >> "$t/docs/verify-release.md"; check_says "$t" > /dev/null
[ "$(place_is "$t" "$PJ" release-apks)" = yes ] && ok "ROW3 place: a jq read of provenance.bundle.json is placed in release-apks" \
  || bad "ROW3 place: the jq read of provenance.bundle.json must be placed in release-apks" "$(head -c 200 "$t/plan.json" 2>&1)"
# the key: only build/keys/release.rsa.pub of the tagged checkout is there; the plan places the command in check and Check accepts
KC="cosign verify-blob $K $B x.txt"
t=$(NOROOTKEY=1 tree "$KC" 0); v=$(check_says "$t")
[ "$v" = accept ] && ok "ROW3 release.rsa.pub is taken from build/keys/ of the tagged checkout (accept)" \
  || bad "ROW3 release.rsa.pub from build/keys/" "got $v: $(head -c 160 "$work/last")"
[ "$(place_is "$t" "$KC" check)" = yes ] && ok "ROW3 place: the release.rsa.pub command is placed in check" \
  || bad "ROW3 place: the release.rsa.pub command must be placed in check" "$(head -c 200 "$t/plan.json" 2>&1)"
# no key in build/keys/ either: the command FAILS naming release.rsa.pub (never not-run, never left for later)
t=$(NOROOTKEY=1 tree "$KC" 0); rm -f "$t/build/keys/release.rsa.pub"; v=$(check_says "$t")
[ "$v" = refuse ] && [[ $(cat "$work/last") == *release.rsa.pub* ]] && ok "ROW3 no release.rsa.pub in build/keys/ fails naming it" \
  || bad "ROW3 no release.rsa.pub in build/keys/" "got $v: $(head -c 160 "$work/last")"
# the four SBOM and lock commands exist only after publish: placed in postverify, accepted by Check without their files, and not in cannot-run
GL="$work/guidelist.py docs/verify-release.md"
SB="cosign verify-blob $K --bundle production.sbom.json.bundle production.sbom.json"
SF="cosign verify-blob $K --bundle fips.sbom.json.bundle fips.sbom.json"
LP="cosign verify-blob $K --bundle production.full.lock.json.bundle production.full.lock.json"
LF="cosign verify-blob $K --bundle fips.full.lock.json.bundle fips.full.lock.json"
for c in "$SB" "$SF" "$LP" "$LF"; do
  t=$(tree "$c" 0); v=$(check_says "$t")
  [ "$v" = accept ] && ok "ROW3 a post-publish SBOM/lock command is accepted by Check without its files: ${c:0:70}" \
    || bad "ROW3 post-publish command without its files at Check: ${c:0:70}" "got $v: $(head -c 160 "$work/last")"
  [ "$(place_is "$t" "$c" postverify)" = yes ] && ok "ROW3 place: the SBOM/lock command is placed in postverify: ${c:0:70}" \
    || bad "ROW3 place: ${c:0:70} must be placed in postverify" "$(head -c 200 "$t/plan.json" 2>&1)"
  t=$(tree "$c" 1); rc=0; g=$(cd "$t" && python3 -I $GL 2>&1) || rc=$?
  [ "$rc" != 0 ] && [[ $g == *"${c:0:40}"* ]] && ok "ROW3 a post-publish SBOM/lock command in cannot-run.json is refused by name: ${c:0:70}" \
    || bad "ROW3 a post-publish command in cannot-run.json: ${c:0:70}" "rc=$rc: ${g:0:160}"
done
# only those four names are postverify's: a similar command with other files is a before-publish command, so its missing operands fail
for c in "cosign verify-blob $K --bundle other.sbom.json.bundle other.sbom.json" "cosign verify-blob $K --bundle production.sbom.json.bundle other.sbom.json"; do
  t=$(tree "$c" 0); v=$(check_says "$t")
  [ "$v" = refuse ] && ok "ROW3 a command that only resembles the four fails on its missing operand: ${c:0:70}" \
    || bad "ROW3 resembling command ${c:0:70} must fail on its missing operand" "got $v"
done
# an image reference is not a file subject: unlisted, it still fails
for c in "cosign verify <IMAGE_REF> $K" "cosign verify <IMAGE_REF_FIPS> $K" \
         "cosign verify-attestation $K --type slsa <IMAGE_REF>" "cosign verify oci://ghcr.io/fosterstack/cache@sha256:$A $K" \
         "cosign verify ghcr.io/fosterstack/cache@sha256:$A $K"; do
  t=$(tree "$c" 0); v=$(check_says "$t")
  [ "$v" = refuse ] && ok "check-guide-plan: unlisted image-reference command (refuse): ${c:0:50}" \
    || bad "check-guide-plan: unlisted image-reference command: ${c:0:50}" "got $v"
done
# anything else with a non-local operand fails closed
for c in "gh release download <TAG> --pattern x.txt" "curl -sSf x.txt" "cosign sign x.txt" \
         "cosign verify-blob $K $B x.txt | jq -e '.ok' f.json" "cosign verify-blob $K $B --insecure-ignore-tlog x.txt"; do
  t=$(tree "$c" 0); v=$(check_says "$t")
  [ "$v" = refuse ] && ok "check-guide-plan: non-local operand of another kind fails closed: ${c:0:50}" \
    || bad "check-guide-plan: non-local operand of another kind: ${c:0:50}" "got $v"
done
# a guide mixing both kinds: the image command is listed, the file command is planned for postverify
IMG="cosign verify <IMAGE_REF> $K"; FILEC="cosign verify-blob $K $B x.txt"
t=$(tree "$IMG" 0); printf '%s\n' '```sh' "$FILEC" '```' >> "$t/docs/verify-release.md"; setlist "$t" "$IMG"
v=$(check_says "$t"); [ "$v" = accept ] && ok "check-guide-plan: listed image command beside a file command (accept)" \
  || bad "check-guide-plan: listed image command beside a file command" "got $v: $(head -c 120 "$work/last")"
[ "$(jq -s '[.[] | select(.run == null)] | length' "$t/plan.json" 2>/dev/null)" = 1 ] \
  && [ "$(jq -s '[.[] | select(.run != null)] | length' "$t/plan.json" 2>/dev/null)" = 1 ] \
  && ok "check-guide-plan: the mixed guide plans the image row as not-run and the file row to run" \
  || bad "check-guide-plan: mixed guide rows" "wanted one null row (image) and one run row (file)"

# the list keeps image-reference commands only: a file-subject entry is refused, naming the entry (Check and guidelist)
GL="$work/guidelist.py docs/verify-release.md"
VB="cosign verify-blob --key release.rsa.pub --bundle x.bundle x"
for c in "$VB" "cosign verify-blob-attestation --key release.rsa.pub --bundle x.bundle --check-claims=false" \
         "jq -e '.ok' x.bundle"; do
  t=$(tree "$c" 1); v=$(check_says "$t")
  [ "$v" = refuse ] && [[ $(cat "$work/last") == *"$c"* ]] && ok "check-guide-plan: a file-subject cannot-run entry is refused by name: ${c:0:50}" \
    || bad "check-guide-plan: a file-subject cannot-run entry: ${c:0:50}" "got $v: $(head -c 160 "$work/last")"
  rc=0; g=$(cd "$t" && python3 -I $GL 2>&1) || rc=$?
  [ "$rc" != 0 ] && [[ $g == *"$c"* ]] && ok "guidelist: a file-subject cannot-run entry is refused by name: ${c:0:50}" \
    || bad "guidelist: a file-subject cannot-run entry: ${c:0:50}" "rc=$rc: ${g:0:160}"
done
for c in "cosign verify <IMAGE_REF> $K" "cosign verify <IMAGE_REF_FIPS> $K"; do
  t=$(tree "$c" 1); rc=0; g=$(cd "$t" && python3 -I $GL 2>&1) || rc=$?
  [ "$rc" = 0 ] && [ "$g" = ok ] && ok "guidelist: an image-reference cannot-run entry is accepted: ${c:0:50}" \
    || bad "guidelist: an image-reference cannot-run entry: ${c:0:50}" "rc=$rc: ${g:0:160}"
done

# the real tree: the real guide with the real list (image-reference commands only) plans with exit 0
rt=$(mktemp -d "$work/real.XXXXXX"); rc=0
(cd "$root" && TAG=v0.3.0 python3 -I bin/check-guide-plan.py docs/verify-release.md docs/verify-release.cannot-run.json \
  "sha256:$A" "$rt/plan.json" "sha256:$A") > "$rt/out" 2>&1 || rc=$?
[ "$rc" = 0 ] && ok "check-guide-plan: the real guide with the real list plans (accept)" \
  || bad "check-guide-plan: the real guide with the real list" "rc=$rc: $(head -c 200 "$rt/out")"
# ROW 3 on the real tree: each of the four SBOM/lock commands is placed in postverify, every provenance.bundle.json command in release-apks, and every row names a known place
jq -e -s 'length > 0 and all(.[]; .place == "check" or .place == "release-apks" or .place == "postverify")' "$rt/plan.json" > /dev/null 2>&1 \
  && ok "ROW3 the real plan names a place (check, release-apks or postverify) for every command" \
  || bad "ROW3 the real plan names a place for every command" "$(jq -c '[.[] | .place]' -s "$rt/plan.json" 2>&1 | head -c 200)"
jq -e -s 'all(.[]; .place != "release-verify")' "$rt/plan.json" > /dev/null 2>&1 \
  && ok "ROW3 release-verify is not a place of the real plan" || bad "ROW3 release-verify is not a place of the real plan" "a row names release-verify"
for n in production.sbom.json fips.sbom.json production.full.lock.json fips.full.lock.json; do
  jq -e -s --arg n "$n" '[.[] | select(.command | test("verify-blob .*--bundle " + ($n | gsub("\\."; "\\.")) + "\\.bundle " + ($n | gsub("\\."; "\\."))))] | length == 1 and all(.[]; .place == "postverify")' "$rt/plan.json" > /dev/null 2>&1 \
    && ok "ROW3 the real plan places the $n verification in postverify" || bad "ROW3 the real plan places the $n verification in postverify" "$(jq -c '[.[] | {command: .command[0:60], place}]' -s "$rt/plan.json" 2>&1 | head -c 400)"
done
jq -e -s '[.[] | select(.command | test("provenance\\.bundle\\.json"))] | length == 3 and all(.[]; .place == "release-apks")' "$rt/plan.json" > /dev/null 2>&1 \
  && ok "ROW3 the real plan places the three provenance.bundle.json commands in release-apks" || bad "ROW3 the real plan places the three provenance.bundle.json commands in release-apks" "$(jq -c '[.[] | {command: .command[0:60], place}]' -s "$rt/plan.json" 2>&1 | head -c 400)"
jq -e -s '[.[] | select(.place == "postverify")] | length >= 4 and ([.[] | select(.place == "postverify" and (.command | test("sbom|lock")))] | length == 4)' "$rt/plan.json" > /dev/null 2>&1 \
  && ok "ROW3 the real plan holds exactly four SBOM/lock commands in postverify" || bad "ROW3 the real plan holds exactly four SBOM/lock commands in postverify" "no"
rc=0; g=$(cd "$root" && python3 -I $GL 2>&1) || rc=$?
[ "$rc" = 0 ] && ok "guidelist: the real list is accepted" || bad "guidelist: the real list" "rc=$rc: ${g:0:200}"
jq -e 'length > 0 and all(.[]; .command | test("<IMAGE_REF(_FIPS)?>"))' "$root/docs/verify-release.cannot-run.json" > /dev/null \
  && ok "the real list holds only image-reference commands" || bad "the real list holds only image-reference commands" "a file command is listed"

# release-postverify reads the guide too (docs/verify-release.md in the cwd, beside the list; no new argument) and
# runs EVERY file-subject command of it in the staged copy: a file such a command names that release-published/
# does not hold fails the run (exit 1), naming the file. The list is empty in these cases: the guide alone decides.
for pair in "cosign verify-blob $K $B absent.txt:absent.txt" "cosign verify-blob $K --bundle absent.bundle other.txt:absent.bundle" \
            "jq -e '.ok' absent.json:absent.json"; do
  cmd=${pair%:*}; file=${pair##*:}
  t=$(tree "$cmd" 0); mkdir "$t/release-published"; : > "$t/release-published/other.txt"
  rc=0; out=$(cd "$t" && GITHUB_REF_NAME=v0.3.0 GITHUB_REPOSITORY=fosterstack/cache python3 -I bin/release-postverify.py 2>&1) || rc=$?
  [ "$rc" = 1 ] && [[ $out == *"$file"* ]] && [[ $out != *Traceback* ]] \
    && ok "release-postverify: a guide file absent from release-published/ fails naming it: $file" \
    || bad "release-postverify: absent file $file" "rc=$rc: ${out:0:200}"
done
# ROW 3 (5): the four SBOM/lock commands run in postverify from the folder of published assets; a missing operand fails the run (non-zero exit) naming it
for miss in production.sbom.json.bundle production.sbom.json fips.sbom.json.bundle fips.sbom.json production.full.lock.json.bundle production.full.lock.json fips.full.lock.json.bundle fips.full.lock.json; do
  t=$(tree "$SB" 0); printf '%s\n' '```sh' "$SF" "$LP" "$LF" '```' >> "$t/docs/verify-release.md"
  mkdir "$t/release-published"; for x in production.sbom.json production.sbom.json.bundle fips.sbom.json fips.sbom.json.bundle production.full.lock.json production.full.lock.json.bundle fips.full.lock.json fips.full.lock.json.bundle; do : > "$t/release-published/$x"; done
  rm -f "$t/release-published/$miss"
  rc=0; out=$(cd "$t" && GITHUB_REF_NAME=v0.3.0 GITHUB_REPOSITORY=fosterstack/cache python3 -I bin/release-postverify.py 2>&1) || rc=$?
  [ "$rc" != 0 ] && [[ $out == *"$miss"* ]] && [[ $out != *Traceback* ]] \
    && ok "ROW3 release-postverify: the SBOM/lock commands fail the run on a missing operand, naming it: $miss" \
    || bad "ROW3 release-postverify: missing $miss must fail the run naming it" "rc=$rc: ${out:0:200}"
done
# an image-only guide with an image-only list behaves as before: it reaches the staged-copy step
t=$(tree "cosign verify <IMAGE_REF> $K" 1); v=$(release_says "$t")
[ "$v" = accept ] && ok "release-postverify: an image-only guide with an image-only list is judged as before (accept)" \
  || bad "release-postverify: image-only guide and list" "got $v"

echo "guide-judge-test: $pass passed, $failn failed"
[ "$failn" = 0 ]
