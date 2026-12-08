#!/usr/bin/env bash
# proves: REQ-REL-017-AC16
# The issue that the job release-failed of release.yml opens tells the operator the truth about what is public.
#   wiring:    sign-and-publish exposes publish_began, assets_began and assets_done as job outputs, each read from a
#              step output, and release-failed reads them as PUBLISH_BEGAN, ASSETS_BEGAN and ASSETS_DONE;
#   behaviour: the run block of release-failed is taken from the real file and run with bash against a fake gh that
#              records its arguments, for the four situations: publishing never began, the images are public but the
#              GitHub release is not, the release is public but the merge did not run, only the merge failed.
# A copy of the file whose release-failed decides from the result of sign-and-publish alone must be refused.
# Needs python3 with PyYAML, jq and bash. No network, no secrets.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d -t release-failed.XXXXXX); trap 'rm -rf "$work"' EXIT
python3 -c 'import yaml' 2> /dev/null || { echo "FAIL python3 needs PyYAML (apt: python3-yaml)"; exit 1; }
command -v jq > /dev/null || { echo "FAIL jq is required"; exit 1; }
pass=0 failn=0
URL="https://github.com/fosterstack/cache/actions/runs/42"

cat > "$work/extract.py" <<'PY'
# extract.py WORKFLOW OUT: writes the run block of the one step of release-failed to OUT
import sys, yaml
steps = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)["jobs"]["release-failed"]["steps"]
if len(steps) != 1: sys.exit("release-failed has %d steps, not one" % len(steps))
open(sys.argv[2], "w").write(steps[0]["run"])
PY
cat > "$work/wiring.py" <<'PY'
# wiring.py WORKFLOW: prints each wiring fault; exits 1 when there is one
import sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)
jobs, bad = d.get("jobs") or {}, []
sp = jobs.get("sign-and-publish") or {}
steps = sp.get("steps") or []
outs = sp.get("outputs") or {}
def ref(v):
    """The step id of a value shaped like ${{ steps.ID.outputs.NAME }}, else None."""
    v = str(v).replace("${{", "").replace("}}", "").strip().split(".")
    return v[1] if len(v) == 4 and v[0] == "steps" and v[2] == "outputs" else None
def index_of(prefix):
    hits = [i for i, s in enumerate(steps) if str(s.get("name", "")).startswith(prefix)]
    return hits[0] if len(hits) == 1 else None
want = {"publish_began": ("release-publish", "run"), "assets_began": ("release-assets", "run"),
        "assets_done": ("release-assets", "after")}
for name, (prefix, kind) in want.items():
    if name not in outs:
        bad.append("sign-and-publish has no output %s" % name); continue
    i, sid = index_of(prefix), ref(outs[name])
    if i is None: bad.append("sign-and-publish has not exactly one step named %s..." % prefix); continue
    if sid is None: bad.append("output %s is not a step output: %s" % (name, outs[name])); continue
    step = steps[i + 1] if kind == "after" else steps[i]
    if i + 1 >= len(steps) and kind == "after": bad.append("no step follows %s" % prefix); continue
    if step.get("id") != sid:
        bad.append("output %s reads step %s, but the writing step is %s" % (name, sid, step.get("id")))
    run = str(step.get("run", ""))
    line = "%s=true" % name
    if line not in run or "$GITHUB_OUTPUT" not in run:
        bad.append("the step of %s does not write %s to GITHUB_OUTPUT" % (name, line))
    if kind == "run" and (line not in run or "witnessed.sh" not in run or run.index(line) > run.index("witnessed.sh")):
        bad.append("the step of %s does not write it before it runs witnessed.sh" % name)
    if kind == "after" and (step.get("if") or step.get("continue-on-error")):
        bad.append("the step of %s must run only when release-assets succeeded, with no if or continue-on-error" % name)
rf = jobs.get("release-failed") or {}
rsteps = rf.get("steps") or []
env = (rsteps[0].get("env") or {}) if len(rsteps) == 1 else {}
for var, name in (("PUBLISH_BEGAN", "publish_began"), ("ASSETS_BEGAN", "assets_began"), ("ASSETS_DONE", "assets_done")):
    if str(env.get(var, "")).replace(" ", "") != "${{needs.sign-and-publish.outputs.%s}}" % name:
        bad.append("release-failed env %s is not needs.sign-and-publish.outputs.%s: %s" % (var, name, env.get(var)))
    if len(rsteps) == 1 and var not in str(rsteps[0].get("run", "")):
        bad.append("release-failed does not read %s: it decides what is published from the job result alone" % var)
print("\n".join(bad))
sys.exit(1 if bad else 0)
PY

# a fake gh: the title and the body it is given, and every argument
mkdir -p "$work/fake"
cat > "$work/fake/gh" <<'GH'
#!/usr/bin/env bash
printf '%s\n' "$@" >> "$FAKE_OUT/args"
printf 'call\n' >> "$FAKE_OUT/calls"
prev=""
for a in "$@"; do
  [ "$prev" = --title ] && printf '%s' "$a" > "$FAKE_OUT/title"
  [ "$prev" = --body ] && printf '%s' "$a" > "$FAKE_OUT/body"
  prev=$a
done
GH
chmod +x "$work/fake/gh"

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
  rc=0
  env -i PATH="$work/fake:$PATH" HOME="$work" FAKE_OUT="$o" GH_TOKEN=t GH_REPO=fosterstack/cache RUN_URL="$URL" \
    NEEDS="$V_NEEDS" RELEASE_TAG="$V_TAG" COMMIT=abc123def BRANCH="$V_BRANCH" GITHUB_EVENT_NAME="$V_EVENT" \
    PUBLISH_BEGAN="$V_PUB" ASSETS_BEGAN="$V_ABEG" ASSETS_DONE="$V_ADONE" bash "$1" > "$o/log" 2>&1 || rc=$?
  title=$(cat "$o/title" 2> /dev/null || true); body=$(cat "$o/body" 2> /dev/null || true)
  calls=$(grep -c . "$o/calls" 2> /dev/null || true)
}
# scenario TAG EVENT BRANCH SP MERGE BUILD PUB ABEG ADONE
scenario() {
  V_TAG=$1 V_EVENT=$2 V_BRANCH=$3 V_PUB=$7 V_ABEG=$8 V_ADONE=$9
  V_NEEDS=$(needs "$1" "$4" "$5" "$6")
}
# the checks: has TEXT and lacks TEXT, case-insensitive and plain
check() {  # check LABEL CONDITION-RESULT
  if [ "$2" = 0 ]; then pass=$((pass + 1)); [ "$quiet" = 1 ] || echo "ok   $1"
  else failn=$((failn + 1)); [ "$quiet" = 1 ] || echo "FAIL $1 :: title=[$title] body=[${body:0:700}] rc=$rc"; fi
}
has_any() {
  local r=1 t
  for t in "${@:3}"; do grep -Fiq -- "$t" <<< "$body" && r=0; done
  check "$1: says one of '${*:3}'" "$r"
}
has()   { local r=0; grep -Fiq -- "$2" <<< "$body" || r=1; check "$1: says '$2'" "$r"; }
lacks() { local r=0; grep -Fiq -- "$2" <<< "$body" && r=1; check "$1: does not say '$2'" "$r"; }
title_has() { local r=0; grep -Fiq -- "$2" <<< "$title" || r=1; check "$1: title has '$2'" "$r"; }
common() {  # common NAME: ran once, made one issue, the run link ends the body
  local r=0 a="$work/out-$1/args"
  { [ "$rc" = 0 ] && [ "$calls" = 1 ] && grep -qx 'issue' "$a" && grep -qx 'create' "$a"; } || r=1
  check "$1: exits 0, one gh issue create" "$r"
  r=0; [[ "$body" == *"Run: $URL" ]] || r=1; check "$1: the body ends with the run link" "$r"
}

quiet=0
suite() {  # suite RUN_FILE: the four situations
  local f=$1 n

  n=a-dispatch-hotfix
  scenario v0.4.1 workflow_dispatch hotfix/parser skipped skipped failure "" "" ""; run_block "$f" $n
  common $n; title_has $n "hotfix release of hotfix/parser failed"
  has $n "hotfix/parser"; has $n "Run Release on main with the same branch"; has $n "reused"; has $n "build"
  lacks $n "is public"; lacks $n "are public"; lacks $n "draft"

  n=a-tag-run
  scenario v0.4.1 push "" skipped skipped failure "" "" ""; run_block "$f" $n
  common $n; title_has $n "release v0.4.1 failed"
  has $n "fix the cause"; has $n "re-run the failed jobs"; has $n "build"
  lacks $n "is public"; lacks $n "are public"; lacks $n "Run Release on main"

  n=a-tag-run-no-tag
  scenario "" push "" skipped skipped failure "" "" ""; run_block "$f" $n
  common $n; title_has $n "the release"; lacks $n "is public"; lacks $n "are public"

  n=a-cancelled-before-publishing
  scenario v0.4.1 push "" cancelled skipped success "" "" ""; run_block "$f" $n
  common $n; has $n "sign-and-publish"; lacks $n "is public"; lacks $n "are public"

  n=b-images-public
  scenario v0.4.1 push "" failure skipped success true "" ""; run_block "$f" $n
  common $n; title_has $n "release v0.4.1 failed"
  has $n "ghcr.io"; has_any $n "docker.io" "docker hub"; has $n "v0.4.1-fips"; has $n "floating"
  has $n "not public"; has $n "fix the cause"; has $n "log"; has $n "re-run the failed jobs"; has $n "sign-and-publish"
  has $n "digest"; lacks $n "will finish"
  lacks $n "draft"; lacks $n "gh release delete"; lacks $n "Nothing is published"

  n=b-images-public-draft
  scenario v0.4.1 push "" failure skipped success true true ""; run_block "$f" $n
  common $n; has $n "ghcr.io"; has_any $n "docker.io" "docker hub"; has $n "v0.4.1-fips"; has $n "not public"
  has $n "draft"; has $n "left behind"; has $n "by hand"; has $n "gh release delete v0.4.1"
  has $n "already has a release"; has $n "re-run the failed jobs"; lacks $n "will finish"
  lacks $n "Nothing is published"

  n=b-hotfix-dispatch
  scenario v0.4.1 workflow_dispatch hotfix/parser cancelled skipped success true true ""; run_block "$f" $n
  common $n; title_has $n "hotfix release of hotfix/parser failed"; has $n "ghcr.io"; has $n "gh release delete v0.4.1"

  n=c-release-public
  scenario v0.4.1 push "" failure skipped success true true true; run_block "$f" $n
  common $n; title_has $n "release v0.4.1 failed"
  has $n "is public"; has $n "sign-and-publish"; has $n "merge"; has $n "did not run"
  has $n "already exists"; has $n "do not re-run"; has $n "abc123def"; has $n "merge commit"
  has $n "main"; has $n "develop"; has $n "release branch"
  lacks $n "gh release delete"; lacks $n "Nothing is published"; lacks $n "re-run the failed jobs"

  n=c-cancelled
  scenario v0.4.1 push "" cancelled skipped success true true true; run_block "$f" $n
  common $n; has $n "is public"; has $n "do not re-run"; has $n "abc123def"; lacks $n "re-run the failed jobs"

  n=c-hotfix-dispatch
  scenario v0.4.1 workflow_dispatch hotfix/parser failure skipped success true true true; run_block "$f" $n
  common $n; title_has $n "hotfix release of hotfix/parser failed"; has $n "is public"; has $n "do not re-run"

  n=d-merge-failed
  scenario v0.4.1 push "" success failure success true true true; run_block "$f" $n
  common $n; title_has $n "release v0.4.1 is published"; title_has $n "merge failed"
  has $n "re-run the failed jobs"; has $n "merge into main and develop"; has $n "nothing is published twice"
  has $n "merge"; lacks $n "gh release delete"; lacks $n "do not re-run"

  n=d-no-tag
  scenario "" push "" success failure success true true true; run_block "$f" $n
  common $n; title_has $n "the release is published"
}

# the real file
ypath="$root/.github/workflows/release.yml"
wout=$(python3 -I "$work/wiring.py" "$ypath" 2>&1) && wrc=0 || wrc=$?
title="" body="" rc=$wrc
check "release.yml: the three outputs and the three env names are wired${wout:+ ($wout)}" "$wrc"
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
before=$failn bpass=$pass; quiet=1; suite "$work/mutant.sh"; quiet=0
caught=$((failn - before)); failn=$before pass=$bpass
if [ "$caught" -gt 0 ]; then r=0; else r=1; fi
check "a release-failed that reads the sign-and-publish result alone is refused by the behaviour ($caught cases)" "$r"

echo "release-failed: $pass passed, $failn failed"
[ "$failn" = 0 ]
