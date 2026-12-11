#!/usr/bin/env bash
# proves: REQ-UAT-001-AC6
# the personas job of promote.yml is the only job with persona steps; the promote job of it has none in the workflow files (REQ-UAT-001-AC6; owner rule
# workflow-grouped-by-purpose: one purpose per file).
#   - each persona step of that job is behind the gate PERSONA_UAT_ENABLED, the job needs promote, is in the environment persona-uat,
#     calls no workflow, and names neither the release signing key's role nor a secret beyond the persona federation and
#     the model id; it reads the candidate and digest from the outputs of promote;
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
PERSONA_SECRETS = ALLOWED_SECRETS - {"AUDITOR_APP_ID", "AUDITOR_APP_PRIVATE_KEY"}
SIGNING = r"RELEASE_KMS_KEY_REF|AWS_ROLE_ARN|AWS_REGION|fosterstack-cache-release-signing|environment.{0,6}\bsign\b|release-sign|release-apks"
PERSONA_THING = (DRIVER + r"|PERSONA_UAT_|ANTHROPIC_|persona-uat-encrypted|localhost:5000|container-debugging|"
                 r"identity token|identity-refresher|--mint-identity|--remove-identity")
def need_list(j):
    n = j.get("needs") or []
    return [n] if isinstance(n, str) else list(n)
for f in sorted(glob.glob(os.path.join(WF, "*.y*ml"))):
    b = os.path.basename(f)
    w = load(f) or {}
    for jn, j in ((w.get("jobs") or {}) if isinstance(w.get("jobs"), dict) else {}).items():
        t = json.dumps(j, sort_keys=True)
        if b == "promote.yml" and jn == "promote":
            # the promote job has no persona step of any kind (REQ-UAT-001-AC6, the two-job rule of Dec 11 2026)
            if j.get("environment") != ENV:
                bad.append("promote.yml job promote is in the environment %r, not the exact expression %s: "
                           "persona-uat admits release/v* and agent does not" % (j.get("environment"), ENV))
            if "uses" in j:
                bad.append("promote.yml job promote calls another workflow")
            if re.search(PERSONA_THING, t) or "registry" in (j.get("services") or {}):
                bad.append("promote.yml job promote has a persona step, secret or registry service: "
                           "the personas job of promote.yml is the only persona job")
            continue
        if b == "promote.yml" and jn == "personas":
            if j.get("environment") != "persona-uat":
                bad.append("promote.yml job personas is in the environment %r, not exactly persona-uat" % j.get("environment"))
            if "uses" in j:
                bad.append("promote.yml job personas calls another workflow")
            if need_list(j) != ["promote"]:
                bad.append("promote.yml job personas needs %s, not promote" % need_list(j))
            if "if" not in j or "inputs.start != 'main'" not in str(j.get("if")):
                bad.append("promote.yml job personas has no job-level if on inputs.start != 'main': start main runs no personas")
            if j.get("runs-on") != "ubuntu-24.04" or "strategy" in j:
                bad.append("promote.yml job personas is not on ubuntu-24.04 without a matrix")
            for s in j.get("steps") or []:
                if re.search(DRIVER, json.dumps(s)) and GATE not in str(s.get("if", "")):
                    bad.append("promote.yml job personas has a persona step without the gate vars.PERSONA_UAT_ENABLED == 'true': %s" % s.get("name"))
            if re.search(SIGNING, t):
                bad.append("promote.yml job personas names the release signing key's role or a signing command")
            extra = set(re.findall(r"secrets\.([A-Za-z0-9_]+)", t)) - PERSONA_SECRETS
            if extra:
                bad.append("promote.yml job personas names secrets beyond the persona federation and the model id: %s" % sorted(extra))
            continue
        if j.get("environment") == "persona-uat":
            bad.append("%s job %s is in the environment persona-uat: "
                       "the personas job of promote.yml is the only persona job" % (b, jn))
        if "persona-uat" in jn:
            bad.append("%s has a job named %s: the personas job of promote.yml is the only persona job" % (b, jn))
        if re.search(DRIVER, json.dumps(j)):
            bad.append("%s job %s runs the persona driver: the personas job of promote.yml is the only persona job"
                       % (b, jn))
pj = (load(os.path.join(WF, "promote.yml")) or {}).get("jobs")
if not isinstance(pj, dict) or "promote" not in pj:
    bad.append("promote.yml has no job named promote")
elif "personas" not in pj:
    bad.append("promote.yml has no job named personas: it is the only persona gate before the release tag")
elif list(pj) != ["promote", "personas"]:
    bad.append("promote.yml has jobs %s: Promote is two jobs, promote and personas (REQ-PROMOTE-001-AC1)" % list(pj))
else:
    pp, ps = pj["promote"], pj["personas"]
    if not any(re.search(DRIVER, json.dumps(s)) for s in ps.get("steps") or []):
        bad.append("promote.yml job personas has no persona step: it is the only persona gate before the release tag")
    perm = ps.get("permissions")
    if perm != {"contents": "read", "packages": "read", "id-token": "write"}:
        bad.append("promote.yml job personas permissions are %s, wanted contents read, packages read, id-token write only" % perm)
    outs = pp.get("outputs") or {}
    if outs.get("candidate") != "${{ steps.plan.outputs.candidate }}" or outs.get("digest") != "${{ steps.plan.outputs.digest }}":
        bad.append("promote.yml job promote outputs %s: wanted candidate and digest from steps.plan.outputs" % outs)
    pt = json.dumps(ps.get("steps") or [])
    if "needs.promote.outputs.candidate" not in pt or "needs.promote.outputs.digest" not in pt:
        bad.append("promote.yml job personas does not read needs.promote.outputs.candidate and .digest")
    if "promote-plan.sh" in pt or "steps.plan" in pt or any(s.get("id") == "plan" for s in ps.get("steps") or []):
        bad.append("promote.yml job personas re-plans: it reads the plan from needs.promote.outputs")
# one comment line above the first job, saying why there are two: the environments differ (agent, persona-uat)
lines = open(os.path.join(WF, "promote.yml")).read().split("\n")
j0 = lines.index("jobs:")
j1 = next((i for i in range(j0 + 1, len(lines)) if lines[i].startswith("  promote:")), j0 + 1)
split_comments = [l for l in lines[j0 + 1:j1] if l.strip().startswith("#")]
if "promote" in (pj or {}) and "personas" in (pj or {}) and (len(split_comments) != 1
        or "agent" not in split_comments[0] or "persona-uat" not in split_comments[0]):
    bad.append("promote.yml has %d comment lines above the job promote, wanted one that names the environments agent and persona-uat: %s"
               % (len(split_comments), split_comments))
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
ONLY="the personas job of promote.yml is the only persona job"
case_ wolfi-refresh-persona-job bad "$ONLY" \
  wolfi-refresh.yml \
  "d['jobs']['persona-uat'] = {'runs-on': 'ubuntu-24.04', 'environment': 'persona-uat', 'steps': []}"
case_ wolfi-refresh-weekly-cron bad "wolfi-refresh.yml keeps only its daily freshness cron" wolfi-refresh.yml "d['on']['schedule'].append({'cron': '43 6 * * 1'})"
case_ wolfi-refresh-weekly-cron-named bad "has the Monday persona cron" wolfi-refresh.yml "d['on']['schedule'].append({'cron': '43 6 * * 1'})"
case_ release-monday-cron bad "has the Monday persona cron" release.yml "d['on']['schedule'] = [{'cron': '43 6 * * 1'}]"
case_ release-persona-call-named bad "$ONLY" \
  release.yml \
  "d['jobs']['persona-uat-rc'] = {'uses': './.github/workflows/release.yml'}"
case_ release-persona-job bad "$ONLY" \
  release.yml \
  "d['jobs']['persona-uat'] = {'runs-on': 'ubuntu-24.04', 'environment': 'persona-uat', 'steps': []}"
case_ release-persona-env bad "is in the environment persona-uat" release.yml "d['jobs']['uat'] = {'runs-on': 'ubuntu-24.04', 'environment': 'persona-uat', 'steps': []}"
case_ ci-runs-the-driver  bad "runs the persona driver" ci.yml "d['jobs']['uat'] = {'runs-on': 'ubuntu-24.04', 'steps': [{'run': 'python3 bin/persona-uat.py --publish'}]}"
# the exception is the job personas and no wider
PERSONA_STEP="{'name': 'p', 'if': \"\${{ vars.PERSONA_UAT_ENABLED == 'true' }}\", 'run': 'python3 bin/persona-uat.py'}"
case_ promote-second-persona-job bad "$ONLY" \
  promote.yml \
  "d['jobs']['personas2'] = {'runs-on': 'ubuntu-24.04', 'steps': [$PERSONA_STEP]}"
case_ promote-extra-job-env bad "is in the environment persona-uat" \
  promote.yml \
  "d['jobs']['extra'] = {'runs-on': 'ubuntu-24.04', 'environment': 'persona-uat', 'steps': []}"
case_ promote-third-job bad "Promote is two jobs" \
  promote.yml \
  "d['jobs']['extra'] = {'runs-on': 'ubuntu-24.04', 'steps': [{'run': 'true'}]}"
case_ promote-matrix-leg-job bad "Promote is two jobs" \
  promote.yml \
  "d['jobs']['acceptance'] = {'runs-on': '\${{ matrix.runner }}', 'steps': [{'run': 'true'}]}"
case_ promote-acceptance-driver bad "runs the persona driver" \
  promote.yml \
  "d['jobs']['extra'] = {'runs-on': 'ubuntu-24.04', 'steps': [{'run': 'python3 bin/persona-uat.py'}]}"
case_ promote-agent-driver bad "runs the persona driver" \
  promote.yml \
  "d['jobs']['extra'] = {'runs-on': 'ubuntu-24.04', 'steps': [{'run': 'python3 bin/persona-uat-agent.py'}]}"
case_ promote-job-removed bad "promote.yml has no job named promote" promote.yml "d['jobs'].pop('promote')"
case_ promote-job-renamed bad "promote.yml has no job named promote" promote.yml "d['jobs']['persona-run'] = d['jobs'].pop('promote')"
case_ personas-job-removed bad "promote.yml has no job named personas" promote.yml "d['jobs'].pop('personas')"
case_ personas-job-renamed bad "promote.yml has no job named personas" promote.yml "d['jobs']['persona-run'] = d['jobs'].pop('personas')"
case_ personas-no-persona-steps bad "promote.yml job personas has no persona step" promote.yml "d['jobs']['personas']['steps'] = [s for s in d['jobs']['personas']['steps'] if 'persona-uat' not in str(s)]"
case_ personas-needs-dropped bad "job personas needs [], not promote" promote.yml "d['jobs']['personas'].pop('needs')"
case_ personas-needs-other bad "job personas needs ['verify'], not promote" promote.yml "d['jobs']['personas']['needs'] = ['verify']"
case_ personas-env-agent bad "job personas is in the environment 'agent', not exactly persona-uat" promote.yml "d['jobs']['personas']['environment'] = 'agent'"
case_ personas-env-expression bad "job personas is in the environment" promote.yml "d['jobs']['personas']['environment'] = d['jobs']['promote']['environment']"
case_ personas-no-job-if bad "job personas has no job-level if" promote.yml "d['jobs']['personas'].pop('if')"
case_ personas-job-if-other bad "job personas has no job-level if" promote.yml "d['jobs']['personas']['if'] = '\${{ always() }}'"
case_ personas-matrix bad "not on ubuntu-24.04 without a matrix" promote.yml "d['jobs']['personas']['strategy'] = {'matrix': {'a': [1]}}"
case_ personas-runner bad "not on ubuntu-24.04 without a matrix" promote.yml "d['jobs']['personas']['runs-on'] = 'ubuntu-latest'"
case_ personas-write-contents bad "permissions are" promote.yml "d['jobs']['personas']['permissions']['contents'] = 'write'"
case_ personas-write-packages bad "permissions are" promote.yml "d['jobs']['personas']['permissions']['packages'] = 'write'"
case_ personas-actions-read bad "permissions are" promote.yml "d['jobs']['personas']['permissions']['actions'] = 'read'"
case_ personas-no-id-token bad "permissions are" promote.yml "d['jobs']['personas']['permissions'].pop('id-token')"
case_ promote-no-outputs bad "job promote outputs" promote.yml "d['jobs']['promote'].pop('outputs')"
case_ promote-no-digest-output bad "job promote outputs" promote.yml "d['jobs']['promote']['outputs'].pop('digest')"
case_ promote-wrong-candidate-output bad "job promote outputs" promote.yml "d['jobs']['promote']['outputs']['candidate'] = '\${{ steps.plan.outputs.candidate_fips }}'"
case_ personas-digest-not-from-needs bad "does not read needs.promote.outputs" promote.yml "d['jobs']['personas']['steps'] = [dict(s, **({'env': {k: v.replace('needs.promote.outputs.digest', 'inputs.start') for k, v in s['env'].items()}} if 'env' in s else {})) for s in d['jobs']['personas']['steps']]"
case_ personas-replans bad "re-plans" promote.yml "d['jobs']['personas']['steps'].insert(1, {'id': 'plan', 'run': 'bash bin/promote-plan.sh'})"
case_ personas-persona-step-no-gate bad "job personas has a persona step without the gate" promote.yml "d['jobs']['personas']['steps'].append({'name': 'ungated', 'run': 'python3 bin/persona-uat.py'})"
case_ personas-persona-step-wrong-gate bad "job personas has a persona step without the gate" promote.yml "d['jobs']['personas']['steps'].append({'name': 'wronggate', 'if': '\${{ always() }}', 'run': 'python3 bin/persona-uat-agent.py'})"
case_ personas-calls bad "job personas calls another workflow" promote.yml "d['jobs']['personas']['uses'] = './.github/workflows/release.yml'"
case_ personas-signing-key bad "job personas names the release signing key's role" promote.yml "d['jobs']['personas'].setdefault('env', {})['RELEASE_KMS_KEY_REF'] = 'x'"
case_ personas-foreign-secret bad "job personas names secrets beyond" promote.yml "d['jobs']['personas']['steps'].append({'run': 'echo x', 'env': {'T': '\${{ secrets.DOCKERHUB_TOKEN }}'}})"
case_ personas-app-secret bad "job personas names secrets beyond" promote.yml "d['jobs']['personas']['steps'].append({'run': 'echo x', 'env': {'T': '\${{ secrets.AUDITOR_APP_ID }}'}})"
case_ promote-env-persona bad "job promote is in the environment 'persona-uat'" promote.yml \
  "d['jobs']['promote']['environment'] = 'persona-uat'"
case_ promote-env-changed bad "not the exact expression" promote.yml \
  "d['jobs']['promote']['environment'] = '\${{ inputs.start == \\'minor\\' && \\'agent\\' || \\'persona-uat\\' }}'"
case_ promote-gets-driver-step bad "job promote has a persona step" promote.yml "d['jobs']['promote']['steps'].append($PERSONA_STEP)"
case_ promote-gets-upload bad "job promote has a persona step" promote.yml "d['jobs']['promote']['steps'].append({'uses': 'actions/upload-artifact@x', 'with': {'name': 'persona-uat-encrypted'}})"
case_ promote-gets-registry bad "job promote has a persona step, secret or registry service" promote.yml "d['jobs']['promote']['services'] = {'registry': {'image': 'registry:3.1.3'}}"
case_ promote-gets-local-copy bad "job promote has a persona step" promote.yml "d['jobs']['promote']['steps'].append({'run': 'skopeo copy docker://x docker://localhost:5000/cache:rc'})"
case_ promote-gets-model-secret bad "job promote has a persona step" promote.yml "d['jobs']['promote']['steps'].append({'run': 'true', 'env': {'M': '\${{ secrets.PERSONA_UAT_MODEL }}'}})"
case_ promote-gets-anthropic-var bad "job promote has a persona step" promote.yml "d['jobs']['promote']['steps'].append({'run': 'true', 'env': {'M': '\${{ secrets.ANTHROPIC_WORKSPACE_ID }}'}})"
case_ promote-calls bad "promote.yml job promote calls another workflow" promote.yml "d['jobs']['promote']['uses'] = './.github/workflows/release.yml'"

echo "persona-uat-file: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
