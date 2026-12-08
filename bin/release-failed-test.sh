#!/usr/bin/env bash
# proves: REQ-REL-017-AC16
# The issue that the job release-failed of release.yml opens tells the operator the truth about what is public,
# decided from what the registries and GitHub show when it runs, never from whether a stage began.
#   wiring:    sign-and-publish exposes release_state, read from a step output of a step that always runs; that step,
#              run against a fake gh, writes public, draft, none or unknown and never fails; the old stage flags are
#              gone; release-failed reads RELEASE_STATE and has the permissions contents read and issues write only;
#   behaviour: the run block of release-failed is taken from the real file and run with bash against a fake gh and
#              a fake skopeo, for: only a later job failed, an earlier job failed, and sign-and-publish failed or was
#              cancelled with every mix of public, missing and unreadable images and release states.
# A copy of the file whose release-failed decides from a job result or from stage flags must be refused.
# Needs python3 with PyYAML, jq and bash. No network, no secrets.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d -t release-failed.XXXXXX); trap 'rm -rf "$work"' EXIT
python3 -c 'import yaml' 2> /dev/null || { echo "FAIL python3 needs PyYAML (apt: python3-yaml)"; exit 1; }
command -v jq > /dev/null || { echo "FAIL jq is required"; exit 1; }
pass=0 failn=0
URL="https://github.com/fosterstack/cache/actions/runs/42"

cat > "$work/extract.py" <<'PY'
# extract.py WORKFLOW OUT [JOB STEP-ID]: writes the run block of the one step of release-failed (or of the step
# STEP-ID of JOB) to OUT
import sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)["jobs"]
if len(sys.argv) > 3:
    hits = [s for s in d[sys.argv[3]]["steps"] if s.get("id") == sys.argv[4]]
    if len(hits) != 1: sys.exit("%s has %d steps with id %s" % (sys.argv[3], len(hits), sys.argv[4]))
    step = hits[0]
else:
    steps = d["release-failed"]["steps"]
    if len(steps) != 1: sys.exit("release-failed has %d steps, not one" % len(steps))
    step = steps[0]
open(sys.argv[2], "w").write(step["run"])
PY
cat > "$work/wiring.py" <<'PY'
# wiring.py WORKFLOW: prints each wiring fault; exits 1 when there is one
import sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)
jobs, bad = d.get("jobs") or {}, []
sp = jobs.get("sign-and-publish") or {}
steps = sp.get("steps") or []
outs = sp.get("outputs") or {}
v = str(outs.get("release_state", "")).replace("${{", "").replace("}}", "").strip().split(".")
sid = v[1] if len(v) == 4 and v[0] == "steps" and v[2] == "outputs" and v[3] == "release_state" else None
if sid is None:
    bad.append("sign-and-publish has no output release_state read from steps.<id>.outputs.release_state")
else:
    hits = [s for s in steps if s.get("id") == sid]
    if len(hits) != 1: bad.append("release_state reads step %s, which sign-and-publish has %d times" % (sid, len(hits)))
    elif "always()" not in str(hits[0].get("if", "")):
        bad.append("the step %s that writes release_state has no if: always(): %s" % (sid, hits[0].get("if")))
    elif "release_state=" not in str(hits[0].get("run", "")) or "$GITHUB_OUTPUT" not in str(hits[0].get("run", "")):
        bad.append("the step %s does not write release_state= to GITHUB_OUTPUT" % sid)
old = ("publish_began", "assets_began", "assets_done")
for name in old:
    if name in outs: bad.append("sign-and-publish still has the output %s" % name)
    for s in steps:
        if name in str(s.get("run", "")) or name in str(s.get("id", "")):
            bad.append("a step of sign-and-publish still mentions %s" % name)
rf = jobs.get("release-failed") or {}
rsteps = rf.get("steps") or []
env = (rsteps[0].get("env") or {}) if len(rsteps) == 1 else {}
run = str(rsteps[0].get("run", "")) if len(rsteps) == 1 else ""
want = "${{needs.sign-and-publish.outputs.release_state}}"
if str(env.get("RELEASE_STATE", "")).replace(" ", "") != want:
    bad.append("release-failed env RELEASE_STATE is not needs.sign-and-publish.outputs.release_state: %s"
               % env.get("RELEASE_STATE"))
if "RELEASE_STATE" not in run:
    bad.append("release-failed does not read RELEASE_STATE: it decides from the job result alone")
for var in ("PUBLISH_BEGAN", "ASSETS_BEGAN", "ASSETS_DONE"):
    if var in env or var in run: bad.append("release-failed still reads %s" % var)
perm = rf.get("permissions") or {}
if perm != {"contents": "read", "issues": "write"}:
    bad.append("release-failed permissions are not contents read and issues write only: %s" % perm)
print("\n".join(bad))
sys.exit(1 if bad else 0)
PY

# a fake gh: the title and the body it is given, and every argument; any other call than issue create is recorded
mkdir -p "$work/fake" "$work/fakegh"
cat > "$work/fake/gh" <<'GH'
#!/usr/bin/env bash
printf '%s\n' "$@" >> "$FAKE_OUT/args"
printf 'call\n' >> "$FAKE_OUT/calls"
[ "${1:-}" = issue ] && [ "${2:-}" = create ] || { echo "unexpected gh $*" >> "$FAKE_OUT/badgh"; exit 1; }
prev=""
for a in "$@"; do
  [ "$prev" = --title ] && printf '%s' "$a" > "$FAKE_OUT/title"
  [ "$prev" = --body ] && printf '%s' "$a" > "$FAKE_OUT/body"
  prev=$a
done
GH
# a fake skopeo: per ref the state in $SKO_MAP ("REF public|none|unknown", the last line of a ref wins)
cat > "$work/fake/skopeo" <<'SK'
#!/usr/bin/env bash
if [ "$#" != 3 ] || [ "$1" != inspect ] || [ "$2" != --raw ] || [[ "$3" != docker://* ]]; then
  echo "unexpected skopeo $*" >> "$FAKE_OUT/badsko"; echo "bad arguments" >&2; exit 2
fi
ref=${3#docker://}
echo "$ref" >> "$FAKE_OUT/skopeo"
state=$(awk -v r="$ref" '$1 == r {s = $2} END {print s}' "$SKO_MAP")
case "$state" in
  public) echo '{}' ;;
  none) echo "manifest unknown" >&2; exit 1 ;;
  unknown) echo "received unexpected HTTP status: 503 Service Unavailable" >&2; exit 1 ;;
  *) echo "$ref" >> "$FAKE_OUT/badsko"; echo "unmapped ref" >&2; exit 2 ;;
esac
SK
# a fake gh for the step that reads the release: GH_MODE true, false, notfound, err, garbage or empty
cat > "$work/fakegh/gh" <<'GH'
#!/usr/bin/env bash
echo "$*" >> "$FAKE_OUT/args"
case "$GH_MODE" in
  true|false) echo "$GH_MODE" ;;
  notfound) echo "release not found" >&2; exit 1 ;;
  err) echo "HTTP 502: Bad Gateway" >&2; exit 1 ;;
  garbage) echo "maybe" ;;
  empty) ;;
esac
GH
chmod +x "$work/fake/gh" "$work/fake/skopeo" "$work/fakegh/gh"

# needs TAG SIGN_AND_PUBLISH_RESULT MERGE_RESULT BUILD_RESULT: a toJSON(needs) of the run
needs() {
  jq -nc --arg tag "$1" --arg sp "$2" --arg m "$3" --arg b "$4" '{
    verify: {result: "success", outputs: {tag: $tag, commit: "abc123def"}}, build: {result: $b},
    assemble: {result: "success"}, compare: {result: "success"}, scan: {result: "success"},
    "sign-and-publish": {result: $sp}, merge: {result: $m}}'
}
# run_block RUN_FILE NAME: runs the block with the environment in V_* variables; sets rc, title, body
run_block() {
  local o="$work/out-$2"; rm -rf "$o"; mkdir -p "$o"
  printf '%s\n' "$V_MAP" > "$o/map"
  rc=0
  env -i PATH="$work/fake:$PATH" HOME="$work" FAKE_OUT="$o" SKO_MAP="$o/map" GH_TOKEN=t GH_REPO=fosterstack/cache \
    RUN_URL="$URL" NEEDS="$V_NEEDS" RELEASE_TAG="$V_TAG" COMMIT=abc123def BRANCH="$V_BRANCH" \
    GITHUB_EVENT_NAME="$V_EVENT" RELEASE_STATE="$V_REL" bash "$1" > "$o/log" 2>&1 || rc=$?
  title=$(cat "$o/title" 2> /dev/null || true); body=$(cat "$o/body" 2> /dev/null || true)
  calls=$(grep -c . "$o/calls" 2> /dev/null || true)
}
# scenario TAG EVENT BRANCH SP MERGE BUILD REL GHCR DOCKER [OVERRIDE-LINES]: GHCR and DOCKER are the state
# (public, none, unknown) of both image tags of that registry; a line "REF STATE" in OVERRIDE-LINES wins
scenario() {
  V_TAG=$1 V_EVENT=$2 V_BRANCH=$3 V_REL=$7
  V_NEEDS=$(needs "$1" "$4" "$5" "$6")
  V_MAP="ghcr.io/fosterstack/cache:$1 $8
ghcr.io/fosterstack/cache:$1-fips $8
docker.io/fosterstack/cache:$1 $9
docker.io/fosterstack/cache:$1-fips $9
${10:-}"
}
# the checks: has TEXT and lacks TEXT, case-insensitive and plain
check() {  # check LABEL CONDITION-RESULT
  if [ "$2" = 0 ]; then pass=$((pass + 1)); [ "$quiet" = 1 ] || echo "ok   $1"
  else failn=$((failn + 1)); [ "$quiet" = 1 ] || echo "FAIL $1 :: title=[$title] body=[${body:0:900}] rc=$rc"; fi
}
has_any() {
  local r=1 t
  for t in "${@:3}"; do grep -Fiq -- "$t" <<< "$body" && r=0; done
  check "$1: says one of '${*:3}'" "$r"
}
has()   { local r=0; grep -Fiq -- "$2" <<< "$body" || r=1; check "$1: says '$2'" "$r"; }
lacks() { local r=0; grep -Fiq -- "$2" <<< "$body" && r=1; check "$1: does not say '$2'" "$r"; }
title_has() { local r=0; grep -Fiq -- "$2" <<< "$title" || r=1; check "$1: title has '$2'" "$r"; }
common() {  # common NAME: ran once, made one issue, no other gh call, the run link ends the body
  local r=0 a="$work/out-$1/args"
  { [ "$rc" = 0 ] && [ "$calls" = 1 ] && grep -qx 'issue' "$a" && grep -qx 'create' "$a" \
    && [ ! -e "$work/out-$1/badgh" ]; } || r=1
  check "$1: exits 0, one gh issue create and no other gh call" "$r"
  r=0; [[ "$body" == *"Run: $URL" ]] || r=1; check "$1: the body ends with the run link" "$r"
}
refs() {  # refs NAME TAG: it read exactly the four image refs and nothing else
  local t=$2 r=0 want got
  want=$(printf '%s\n' ghcr.io/fosterstack/cache:"$t" ghcr.io/fosterstack/cache:"$t"-fips \
    docker.io/fosterstack/cache:"$t" docker.io/fosterstack/cache:"$t"-fips | sort)
  got=$(sort -u "$work/out-$1/skopeo" 2> /dev/null || true)
  [ "$got" = "$want" ] && [ ! -e "$work/out-$1/badsko" ] || r=1
  check "$1: reads exactly the four image refs" "$r"
}
nothing() { has_any "$1" "-" "nothing is published" "nothing was published" "nothing has been published"; }

quiet=0
suite() {  # suite RUN_FILE: the situations of the rules R2 to R4
  local f=$1 n g=ghcr.io/fosterstack/cache d=docker.io/fosterstack/cache

  # R2: only a later job failed
  n=r2-merge-failed
  scenario v0.4.1 push "" success failure success public public public; run_block "$f" $n
  common $n; title_has $n "published"; title_has $n "failed"; title_has $n "v0.4.1"
  has $n "re-run the failed jobs"; has $n "merge"; has $n "nothing is published twice"; lacks $n "gh release delete"
  lacks $n "do not re-run"; lacks $n "draft"

  n=r2-no-tag
  scenario "" push "" success failure success public public public; run_block "$f" $n
  common $n; title_has $n "published"; has $n "re-run the failed jobs"

  n=r2-hotfix-merge-failed
  scenario v0.4.1 workflow_dispatch hotfix/parser success failure success "" none none; run_block "$f" $n
  common $n; title_has $n "published"; has $n "re-run the failed jobs"; lacks $n "gh release delete"

  # R3: an earlier job failed, sign-and-publish was skipped
  n=r3-dispatch-hotfix
  scenario v0.4.1 workflow_dispatch hotfix/parser skipped skipped failure "" none none; run_block "$f" $n
  common $n; has $n "hotfix/parser"; has $n "Run Release on main with the same branch"; has $n "reused"; has $n "build"
  nothing $n; lacks $n "is public"; lacks $n "are public"; lacks $n "gh release delete"

  n=r3-tag-run
  scenario v0.4.1 push "" skipped skipped failure "" none none; run_block "$f" $n
  common $n; title_has $n "v0.4.1"; has $n "fix the cause"; has $n "re-run the failed jobs"; has $n "build"
  nothing $n; lacks $n "is public"; lacks $n "are public"; lacks $n "Run Release on main"

  n=r3-tag-run-no-tag
  scenario "" push "" skipped skipped failure "" none none; run_block "$f" $n
  common $n; nothing $n; lacks $n "is public"; lacks $n "are public"

  # R4a: the release is public
  n=r4a-images-public
  scenario v0.4.1 push "" failure skipped success public public public; run_block "$f" $n
  common $n; refs $n v0.4.1; title_has $n "public"; title_has $n "failed"; title_has $n "v0.4.1"
  has $n "$g:v0.4.1-fips"; has $n "$d:v0.4.1"; has $n "never delete"; has $n "do not re-run"; has $n "sign-and-publish"
  has $n "already exists"; has $n "did not run"; has $n "abc123def"; has $n "merge commit"; has $n "main"
  has $n "develop"
  lacks $n "gh release delete"; lacks $n "Nothing is published"

  n=r4a-hotfix-dispatch
  scenario v0.4.1 workflow_dispatch hotfix/parser failure skipped success public public none; run_block "$f" $n
  common $n; refs $n v0.4.1; title_has $n "public"; title_has $n "failed"; has $n "$g:v0.4.1"
  has $n "never delete"; has $n "do not re-run"; has $n "abc123def"; has $n "merge commit"; has $n "main"
  has $n "develop"; has $n "release branch"; lacks $n "gh release delete"; lacks $n "Nothing is published"

  n=r4a-cancelled-images-none
  scenario v0.4.1 push "" cancelled skipped success public none none; run_block "$f" $n
  common $n; refs $n v0.4.1; title_has $n "public"; has $n "never delete"; has $n "do not re-run"
  has $n "abc123def"; lacks $n "gh release delete"; lacks $n "Nothing is published"

  n=r4a-ghcr-public-docker-none
  scenario v0.4.1 push "" failure skipped success public public none; run_block "$f" $n
  common $n; refs $n v0.4.1; title_has $n "public"; has $n "never delete"; has $n "$g:v0.4.1"
  lacks $n "gh release delete"; lacks $n "Nothing is published"

  n=r4a-images-unknown
  scenario v0.4.1 push "" failure skipped success public unknown unknown; run_block "$f" $n
  common $n; refs $n v0.4.1; title_has $n "public"; has $n "never delete"; has $n "unknown"; has $n "$g:v0.4.1"
  lacks $n "gh release delete"; lacks $n "re-run the failed jobs"; lacks $n "Nothing is published"
  lacks $n "none of v0.4.1 is public"; has $n "no image was read as public"

  n=r4a-images-public-docker-unknown
  scenario v0.4.1 push "" failure skipped success public public unknown; run_block "$f" $n
  common $n; refs $n v0.4.1; has $n "never delete"; has $n "unknown"; lacks $n "gh release delete"
  lacks $n "re-run the failed jobs"

  # R4b: the release is a draft
  n=r4b-draft-images-none
  scenario v0.4.1 push "" failure skipped success draft none none; run_block "$f" $n
  common $n; refs $n v0.4.1; has $n "draft"; has $n "not public"; has $n "by hand"; has $n "gh release delete v0.4.1"
  has $n "already has a release"; lacks $n "Nothing is published"

  n=r4b-draft-images-public
  scenario v0.4.1 push "" failure skipped success draft public public; run_block "$f" $n
  common $n; refs $n v0.4.1; has $n "draft"; has $n "not public"; has $n "by hand"; has $n "gh release delete v0.4.1"
  has $n "$g:v0.4.1"; has $n "$d:v0.4.1-fips"; lacks $n "Nothing is published"; lacks $n "will finish"

  n=r4b-draft-cancelled-hotfix
  scenario v0.4.1 workflow_dispatch hotfix/parser cancelled skipped success draft public none; run_block "$f" $n
  common $n; refs $n v0.4.1; has $n "draft"; has $n "gh release delete v0.4.1"; has $n "by hand"; has $n "$g:v0.4.1"

  n=r4b-draft-ghcr-unknown
  scenario v0.4.1 push "" failure skipped success draft unknown none; run_block "$f" $n
  common $n; refs $n v0.4.1; has $n "draft"; has $n "gh release delete v0.4.1"; has $n "unknown"
  has $n "$g:v0.4.1"; lacks $n "re-run the failed jobs"; lacks $n "Nothing is published"
  lacks $n "none of v0.4.1 is public"; has $n "no image was read as public"

  # R4c: nothing is public
  n=r4c-nothing-tag-run
  scenario v0.4.1 push "" failure skipped success none none none; run_block "$f" $n
  common $n; refs $n v0.4.1; nothing $n; has $n "fix the cause"; has $n "re-run the failed jobs"
  lacks $n "gh release delete"; lacks $n "never delete"; lacks $n "do not re-run"; lacks $n "unknown"
  has $n "none of v0.4.1 is public"

  n=r4c-nothing-hotfix-dispatch
  scenario v0.4.1 workflow_dispatch hotfix/parser cancelled skipped success none none none; run_block "$f" $n
  common $n; refs $n v0.4.1; nothing $n; has $n "Run Release on main with the same branch"
  has $n "reused"; lacks $n "gh release delete"; lacks $n "unknown"

  # R4d: some images are public, the release is not
  n=r4d-ghcr-public-release-none
  scenario v0.4.1 push "" failure skipped success none public none; run_block "$f" $n
  common $n; refs $n v0.4.1; has $n "$g:v0.4.1"; has $n "$g:v0.4.1-fips"; has $n "start no new run"; has $n "digest"
  has $n "fix the cause"; has $n "sign-and-publish"; has $n "log"; has $n "re-run the failed jobs"
  has $n "already show"; lacks $n "$d:v0.4.1 "; lacks $n "will finish"; lacks $n "Nothing is published"
  lacks $n "gh release delete"; lacks $n "never delete"

  n=r4d-both-registries-release-none
  scenario v0.4.1 push "" failure skipped success none public public; run_block "$f" $n
  common $n; refs $n v0.4.1; has $n "$g:v0.4.1"; has $n "$d:v0.4.1-fips"; has $n "start no new run"
  has $n "re-run the failed jobs"; lacks $n "will finish"; lacks $n "Nothing is published"; lacks $n "gh release delete"

  n=r4d-only-fips-public-cancelled
  scenario v0.4.1 push "" cancelled skipped success none none none "$g:v0.4.1-fips public"; run_block "$f" $n
  common $n; refs $n v0.4.1; has $n "$g:v0.4.1-fips"; has $n "start no new run"; has $n "re-run the failed jobs"
  lacks $n "will finish"; lacks $n "Nothing is published"

  n=r4d-hotfix-dispatch
  scenario v0.4.1 workflow_dispatch hotfix/parser failure skipped success none public none; run_block "$f" $n
  common $n; refs $n v0.4.1; has $n "$g:v0.4.1"; has $n "start no new run"; has $n "re-run the failed jobs"
  lacks $n "will finish"; lacks $n "Nothing is published"

  n=r4d-draft-images-public-still-says-delete
  scenario v0.4.1 push "" failure skipped success draft public none; run_block "$f" $n
  common $n; has $n "start no new run"; has $n "re-run the failed jobs"; has $n "gh release delete v0.4.1"

  # R4e: anything unreadable is unknown and gets no re-run and no delete advice
  n=r4e-ghcr-public-docker-unknown
  scenario v0.4.1 push "" failure skipped success none public unknown; run_block "$f" $n
  common $n; refs $n v0.4.1; has $n "unknown"; has $n "$d:v0.4.1"; has $n "$g:v0.4.1"; has $n "log"; has $n "registries"
  has $n "Releases page"; has $n "by hand"; lacks $n "re-run the failed jobs"; lacks $n "gh release delete"
  lacks $n "Nothing is published"; lacks $n "will finish"

  n=r4e-images-none-release-unknown
  scenario v0.4.1 push "" failure skipped success unknown none none; run_block "$f" $n
  common $n; refs $n v0.4.1; has $n "unknown"; has $n "release"; has $n "log"; has $n "registries"
  has $n "Releases page"; has $n "by hand"; lacks $n "re-run the failed jobs"; lacks $n "gh release delete"
  lacks $n "Nothing is published"

  n=r4e-empty-release-state-images-none
  scenario v0.4.1 push "" failure skipped success "" none none; run_block "$f" $n
  common $n; refs $n v0.4.1; has $n "unknown"; has $n "Releases page"; lacks $n "re-run the failed jobs"
  lacks $n "gh release delete"; lacks $n "Nothing is published"

  n=r4e-release-unknown-images-public
  scenario v0.4.1 push "" failure skipped success unknown public public; run_block "$f" $n
  common $n; refs $n v0.4.1; has $n "unknown"; has $n "$g:v0.4.1"; has $n "Releases page"
  lacks $n "re-run the failed jobs"; lacks $n "gh release delete"; lacks $n "Nothing is published"

  n=r4e-release-public-images-unknown-cancelled
  scenario v0.4.1 push "" cancelled skipped success public unknown unknown; run_block "$f" $n
  common $n; refs $n v0.4.1; title_has $n "public"; has $n "never delete"; has $n "unknown"
  lacks $n "re-run the failed jobs"; lacks $n "gh release delete"; lacks $n "Nothing is published"
  lacks $n "none of v0.4.1 is public"; has $n "no image was read as public"

  n=r4e-release-none-one-ref-unknown
  scenario v0.4.1 push "" failure skipped success none none none "$d:v0.4.1-fips unknown"; run_block "$f" $n
  common $n; refs $n v0.4.1; has $n "unknown"; has $n "$d:v0.4.1-fips"; lacks $n "re-run the failed jobs"
  lacks $n "gh release delete"; lacks $n "Nothing is published"
  lacks $n "none of v0.4.1 is public"; has $n "no image was read as public"
}

# state_case NAME MODE EXPECT: the step that reads the release writes release_state=EXPECT, once, and exits 0
state_case() {
  local o="$work/st-$1" r=0 got
  rm -rf "$o"; mkdir -p "$o"; : > "$o/gho"
  rc=0
  env -i PATH="$work/fakegh:$PATH" HOME="$work" FAKE_OUT="$o" GH_MODE="$2" GH_TOKEN=t RELEASE_TAG=v0.4.1 \
    RELEASE_COMMIT=abc123def GITHUB_OUTPUT="$o/gho" bash -e "$work/state.sh" > "$o/log" 2>&1 || rc=$?
  got=$(cat "$o/gho")
  title="" body="wrote [$got] args [$(cat "$o/args" 2> /dev/null || true)]"
  { [ "$rc" = 0 ] && [ "$got" = "release_state=$3" ] && grep -q 'release view v0.4.1' "$o/args"; } || r=1
  check "the step that reads the release, gh says $2: writes release_state=$3, exits 0" "$r"
}

# the real file
ypath="$root/.github/workflows/release.yml"
wout=$(python3 -I "$work/wiring.py" "$ypath" 2>&1) && wrc=0 || wrc=$?
title="" body="" rc=$wrc
check "release.yml: release_state, RELEASE_STATE, removed flags and permissions are wired${wout:+ ($wout)}" "$wrc"
srun=0; python3 -I "$work/extract.py" "$ypath" "$work/state.sh" sign-and-publish release_state \
  2> "$work/state.err" || srun=$?
if [ "$srun" != 0 ] || [ "$wrc" != 0 ]; then
  title="" body="$(cat "$work/state.err")" rc=$srun
  check "the step that writes release_state has a run block" "$srun"
else
  state_case draft true draft; state_case public false public; state_case none notfound none
  state_case unknown-error err unknown; state_case unknown-garbage garbage unknown
  state_case unknown-empty empty unknown
fi
extract_rc=0; python3 -I "$work/extract.py" "$ypath" "$work/real.sh" 2> "$work/extract.err" || extract_rc=$?
if [ "$extract_rc" != 0 ]; then
  title="" body="$(cat "$work/extract.err")" rc=$extract_rc
  check "release-failed has one step with a run block" 1
else suite "$work/real.sh"; fi

# a copy that decides from the result of sign-and-publish alone is refused, by the wiring and by the behaviour
cat > "$work/mutant.sh" <<'MUT'
set -euo pipefail
failed=$(jq -r 'to_entries | map(select(.value.result | IN("failure", "cancelled")) | .key) | join(", ")' <<< "$NEEDS")
published=$(jq -r '."sign-and-publish".result' <<< "$NEEDS")
what="${RELEASE_TAG:-the release}"
if [ "$published" = success ]; then
  title="release $what is published, but $failed failed"
  body="$what is published. The failed jobs: $failed. Re-run the failed jobs of the run."
else
  title="release $what failed"
  body="The release run for $what failed: $failed. Nothing is published."
fi
gh issue create --title "$title" --body "$body Run: $RUN_URL"
MUT
# a copy that decides from the flags of the stages that began (the old interface) is refused by the behaviour
cat > "$work/mutant2.sh" <<'MUT'
set -euo pipefail
what="${RELEASE_TAG:-the release}"
if [ "${PUBLISH_BEGAN:-}" = true ]; then
  body="The images of $what are public. Re-run the failed jobs. Delete the release with gh release delete $what."
else
  body="The release run for $what failed. Nothing is published."
fi
gh issue create --title "release $what failed" --body "$body Run: $RUN_URL"
MUT
python3 -I - "$ypath" "$work/mutant.sh" "$work/mutant.yml" <<'PY'
import sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)
d["jobs"]["release-failed"]["steps"][0]["run"] = open(sys.argv[2]).read()
yaml.safe_dump(d, open(sys.argv[3], "w"), sort_keys=False, width=100000)
PY
mrc=0; python3 -I "$work/wiring.py" "$work/mutant.yml" > "$work/mutant.out" 2>&1 || mrc=$?
title="" body="" rc=0
if [ "$mrc" = 1 ] && grep -Fq "from the job result alone" "$work/mutant.out"; then r=0; else r=1; fi
check "a release-failed that reads the sign-and-publish result alone is refused by the wiring" "$r"
for m in mutant mutant2; do
  before=$failn bpass=$pass; quiet=1; suite "$work/$m.sh"; quiet=0
  caught=$((failn - before)); failn=$before pass=$bpass
  if [ "$caught" -gt 0 ]; then r=0; else r=1; fi
  check "a release-failed like $m (job result or stage flags only) is refused by the behaviour ($caught cases)" "$r"
done

echo "release-failed: $pass passed, $failn failed"
[ "$failn" = 0 ]
