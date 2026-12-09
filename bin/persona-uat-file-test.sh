#!/usr/bin/env bash
# proves: REQ-UAT-001-AC6
# the promote job of promote.yml is the only job with persona steps in the workflow files (REQ-UAT-001-AC6; owner rule
# workflow-grouped-by-purpose: one purpose per file).
#   - each persona step of that job is behind the gate PERSONA_UAT_ENABLED, the job calls no workflow, and names
#     neither the release signing key's role nor a secret beyond the persona federation, the model ids and the
#     auditor App (AUDITOR_APP_ID, AUDITOR_APP_PRIVATE_KEY);
#   - no other job is in the environment persona-uat, is named for it, or runs the persona driver;
#   - wolfi-refresh.yml keeps only its daily cron, and no file has the old Monday persona cron (persona tests run only
#     at code promotion, never on a timer).
# Judged from the PARSED workflows; the real file must pass, each mutated copy must be
# refused FOR THE REASON NAMED. Needs python3 with PyYAML. No network, no secrets.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0
python3 -c 'import yaml' 2> /dev/null || { echo "FAIL python3 needs PyYAML (install the python3-yaml package)"; exit 1; }
cat > "$work/judge.py" <<'PY'
import glob, json, os, re, sys, yaml
tree = sys.argv[1]                                    # a repository root (the real one, or a scratch copy with one workflow edited)
WF = os.path.join(tree, ".github/workflows")
CRON = "43 6 * * 1"                                  # the old Monday persona cron: no file has it any more
ALLOWED_SECRETS = {"ANTHROPIC_FEDERATION_RULE_ID", "ANTHROPIC_ORGANIZATION_ID", "ANTHROPIC_SERVICE_ACCOUNT_ID",
                   "ANTHROPIC_WORKSPACE_ID", "PERSONA_UAT_MODEL", "AUDITOR_APP_ID", "AUDITOR_APP_PRIVATE_KEY"}
def load(p): return yaml.load(open(p), Loader=yaml.BaseLoader)
bad = []
DRIVER = r"bin/persona-uat(-agent)?\.py"
ENV = "${{ (inputs.start == 'minor' || inputs.start == 'major') && 'agent' || 'persona-uat' }}"
GATE = "vars.PERSONA_UAT_ENABLED == 'true'"
for f in sorted(glob.glob(os.path.join(WF, "*.y*ml"))):
    b = os.path.basename(f)
    w = load(f) or {}
    for jn, j in ((w.get("jobs") or {}) if isinstance(w.get("jobs"), dict) else {}).items():
        # the one exception (REQ-UAT-001-AC6): the job promote of promote.yml, whose persona steps are each behind the gate,
        # which calls no workflow, has no signing key and no secret beyond the persona federation and the auditor App
        if b == "promote.yml" and jn == "promote":
            t = json.dumps(j, sort_keys=True)
            if j.get("environment") != ENV:
                bad.append("promote.yml job promote is in the environment %r, not the exact expression %s: "
                           "persona-uat admits release/v* and agent does not" % (j.get("environment"), ENV))
            if "uses" in j:
                bad.append("promote.yml job promote calls another workflow")
            for s in j.get("steps") or []:
                if re.search(DRIVER, json.dumps(s)) and GATE not in str(s.get("if", "")):
                    bad.append("promote.yml job promote has a persona step without the gate vars.PERSONA_UAT_ENABLED == 'true': %s" % s.get("name"))
            if re.search(r"RELEASE_KMS_KEY_REF|AWS_ROLE_ARN|AWS_REGION|fosterstack-cache-release-signing|environment.{0,6}\bsign\b|release-sign|release-apks", t):
                bad.append("promote.yml job promote names the release signing key's role or a signing command")
            extra = set(re.findall(r"secrets\.([A-Za-z0-9_]+)", t)) - ALLOWED_SECRETS
            if extra:
                bad.append("promote.yml job promote names secrets beyond the persona federation, the model ids and the auditor App: %s" % sorted(extra))
            continue
        if j.get("environment") == "persona-uat":
            bad.append("%s job %s is in the environment persona-uat: "
                       "the promote job of promote.yml is the only persona job" % (b, jn))
        if "persona-uat" in jn:
            bad.append("%s has a job named %s: the promote job of promote.yml is the only persona job" % (b, jn))
        if re.search(DRIVER, json.dumps(j)):
            bad.append("%s job %s runs the persona driver: the promote job of promote.yml is the only persona job"
                       % (b, jn))
pj = (load(os.path.join(WF, "promote.yml")) or {}).get("jobs")
if not isinstance(pj, dict) or "promote" not in pj:
    bad.append("promote.yml has no job named promote: it is the only persona gate before the release tag")
elif list(pj) != ["promote"]:
    bad.append("promote.yml has jobs %s: Promote is one job named promote (REQ-PROMOTE-001-AC1)" % sorted(pj))
elif not any(re.search(DRIVER, json.dumps(s)) for s in pj["promote"].get("steps") or []):
    bad.append("promote.yml job promote has no persona step: it is the only persona gate before the release tag")
gf = load(os.path.join(WF, "wolfi-refresh.yml")) or {}
crons = [c.get("cron") for c in ((gf.get("on") or {}).get("schedule") or [])]
if crons != ["23 6 * * *"]:
    bad.append("wolfi-refresh.yml keeps only its daily freshness cron: %s" % crons)
for f in sorted(glob.glob(os.path.join(WF, "*.y*ml"))):
    w_ = load(f) or {}
    on_ = w_.get("on") if isinstance(w_.get("on"), dict) else {}
    for c in on_.get("schedule") or []:
        if isinstance(c, dict) and c.get("cron") == CRON:
            bad.append("%s has the Monday persona cron: no file has a persona cron any more" % os.path.basename(f))
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
# case NAME want WORD FILE EDIT   (FILE: the workflow file edited in a scratch copy of the workflows; EDIT: python on the parsed document d; empty = the real tree)
case_() {
  local t="$work/tree-$1"; rm -rf "$t"; mkdir -p "$t/.github/workflows"; cp "$root"/.github/workflows/*.y*ml "$t/.github/workflows/"
  if [ -n "${5:-}" ]; then python3 - "$t/.github/workflows/$4" "$5" "$root/.github/workflows/release.yml" <<'PY' \
    || { failn=$((failn+1)); echo "FAIL $1 (the mutation did not apply, or its guard refused it)"; return 0; }
import copy, sys, yaml
p, edit, real = sys.argv[1], sys.argv[2], sys.argv[3]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
before = copy.deepcopy(d.get("jobs") or {})
exec(edit)
# the guard: a job the edit adds or changes may only need a job of release.yml or of the edited file, so no case
# can name a retired job
known = set((yaml.load(open(real), Loader=yaml.BaseLoader).get("jobs") or {})) | set(before)
for jn, j in (d.get("jobs") or {}).items():
    if jn in before and before[jn].get("needs") == j.get("needs"):
        continue
    n = j.get("needs") or []
    for name in ([n] if isinstance(n, str) else n):
        if name not in known:
            print("GUARD: mutation job %s needs %s, which is no job of release.yml or of the edited file (%s)"
                  % (jn, name, sorted(known)))
            sys.exit(3)
yaml.safe_dump(d, open(p, "w"), sort_keys=False, width=100000)
PY
  fi
  local out rc=0
  out=$(python3 "$work/judge.py" "$t" 2>&1) || rc=$?
  if [ "$2" = ok ]; then
    if [ "$rc" = 0 ]; then pass=$((pass+1)); echo "PASS $1 -> ok"; else failn=$((failn+1)); echo "FAIL $1 -> $out"; fi
  elif [ "$rc" = 1 ] && grep -Fq -- "$3" <<< "$out"; then pass=$((pass+1)); echo "PASS $1 -> refused ($3)"
  else failn=$((failn+1)); echo "FAIL $1 -> rc=$rc, wanted a refusal containing '$3': ${out:0:400}"; fi
}
case_ real ok "" "" ""
# the other files
case_ wolfi-refresh-persona-job bad "the promote job of promote.yml is the only persona job" \
  wolfi-refresh.yml \
  "d['jobs']['persona-uat'] = {'runs-on': 'ubuntu-24.04', 'environment': 'persona-uat', 'steps': []}"
case_ wolfi-refresh-weekly-cron bad "wolfi-refresh.yml keeps only its daily freshness cron" wolfi-refresh.yml "d['on']['schedule'].append({'cron': '43 6 * * 1'})"
case_ wolfi-refresh-weekly-cron-named bad "has the Monday persona cron" wolfi-refresh.yml "d['on']['schedule'].append({'cron': '43 6 * * 1'})"
case_ release-monday-cron bad "has the Monday persona cron" release.yml "d['on']['schedule'] = [{'cron': '43 6 * * 1'}]"
case_ release-persona-call-named bad "the promote job of promote.yml is the only persona job" \
  release.yml \
  "d['jobs']['persona-uat-rc'] = {'uses': './.github/workflows/release.yml'}"
case_ release-persona-job bad "the promote job of promote.yml is the only persona job" \
  release.yml \
  "d['jobs']['persona-uat'] = {'runs-on': 'ubuntu-24.04', 'environment': 'persona-uat', 'steps': []}"
case_ release-persona-env bad "is in the environment persona-uat" release.yml "d['jobs']['uat'] = {'runs-on': 'ubuntu-24.04', 'environment': 'persona-uat', 'steps': []}"
case_ ci-runs-the-driver  bad "runs the persona driver" ci.yml "d['jobs']['uat'] = {'runs-on': 'ubuntu-24.04', 'steps': [{'run': 'python3 bin/persona-uat.py --publish'}]}"
# the exception is that one job and no wider
PERSONA_STEP="{'name': 'p', 'if': \"\${{ vars.PERSONA_UAT_ENABLED == 'true' }}\", 'run': 'python3 bin/persona-uat.py --mode rc'}"
case_ promote-second-persona-job bad "the promote job of promote.yml is the only persona job" \
  promote.yml \
  "d['jobs']['personas2'] = {'runs-on': 'ubuntu-24.04', 'steps': [$PERSONA_STEP]}"
case_ promote-extra-job-env bad "is in the environment persona-uat" \
  promote.yml \
  "d['jobs']['extra'] = {'runs-on': 'ubuntu-24.04', 'environment': 'persona-uat', 'steps': []}"
case_ promote-second-job bad "Promote is one job named promote" \
  promote.yml \
  "d['jobs']['extra'] = {'runs-on': 'ubuntu-24.04', 'steps': [{'run': 'true'}]}"
case_ promote-matrix-leg-job bad "Promote is one job named promote" \
  promote.yml \
  "d['jobs']['acceptance'] = {'runs-on': '\${{ matrix.runner }}', 'steps': [{'run': 'true'}]}"
case_ promote-acceptance-driver bad "runs the persona driver" \
  promote.yml \
  "d['jobs']['extra'] = {'runs-on': 'ubuntu-24.04', 'steps': [{'run': 'python3 bin/persona-uat.py --mode rc'}]}"
case_ promote-agent-driver bad "runs the persona driver" \
  promote.yml \
  "d['jobs']['extra'] = {'runs-on': 'ubuntu-24.04', 'steps': [{'run': 'python3 bin/persona-uat-agent.py'}]}"
case_ promote-job-removed bad "promote.yml has no job named promote" promote.yml "d['jobs'].pop('promote')"
case_ promote-job-renamed bad "promote.yml has no job named promote" promote.yml "d['jobs']['persona-run'] = d['jobs'].pop('promote')"
case_ promote-no-persona-steps bad "promote.yml job promote has no persona step" promote.yml "d['jobs']['promote']['steps'] = [s for s in d['jobs']['promote']['steps'] if 'persona-uat' not in str(s)]"
case_ promote-persona-env bad "promote.yml job promote is in the environment 'persona-uat'" promote.yml \
  "d['jobs']['promote']['environment'] = 'persona-uat'"
case_ promote-env-changed bad "not the exact expression" promote.yml \
  "d['jobs']['promote']['environment'] = '\${{ inputs.start == \\'minor\\' && \\'agent\\' || \\'persona-uat\\' }}'"
case_ promote-persona-step-no-gate bad "has a persona step without the gate" promote.yml "d['jobs']['promote']['steps'].append({'name': 'ungated', 'run': 'python3 bin/persona-uat.py --mode rc'})"
case_ promote-persona-step-wrong-gate bad "has a persona step without the gate" promote.yml "d['jobs']['promote']['steps'].append({'name': 'wronggate', 'if': '\${{ always() }}', 'run': 'python3 bin/persona-uat-agent.py'})"
case_ promote-calls bad "promote.yml job promote calls another workflow" promote.yml "d['jobs']['promote']['uses'] = './.github/workflows/release.yml'"
case_ promote-signing-key bad "promote.yml job promote names the release signing key's role" promote.yml "d['jobs']['promote'].setdefault('env', {})['RELEASE_KMS_KEY_REF'] = 'x'"
case_ promote-foreign-secret bad "promote.yml job promote names secrets beyond" promote.yml "d['jobs']['promote']['steps'].append({'run': 'echo x', 'env': {'T': '\${{ secrets.DOCKERHUB_TOKEN }}'}})"

echo "persona-uat-file: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
