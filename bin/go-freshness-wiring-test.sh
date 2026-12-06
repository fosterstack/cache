#!/usr/bin/env bash
# proves: REQ-REL-004-AC4
# proves: REQ-UAT-001-AC6
# go-freshness.yml opens its bump PR with the auditor App's token (owner, Oct 2; advisor 0055): the check job's own token
# is read-only; it runs in the main-only agent environment; the App token is minted with exactly the auditor's scope
# (repositories: cache; contents and pull-requests write; nothing else) and only the bump step uses it; the checkout
# keeps no credential. The real workflow must pass; each mutated copy must be caught.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0
judge() { python3 - "$1" "${2:-$root}" <<'PY'
import glob, json, os, re, sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)
tree = sys.argv[2]
bad = []
# (SEC-157-02 B): repository-wide, the jobs that may reach the agent environment, the App's secrets, the token action,
# every secret (toJSON) or inherited secrets are exactly these; a new consumer must come through review and be listed.
ALLOWED = {("agent-review-gate.yml", "record"), ("auditor.yml", "audit"),
           ("auditor.yml", "panel-probe"), ("dependabot-reviewer.yml", "review"), ("go-freshness.yml", "check"), ("wolfi-refresh.yml", "refresh"),
           ("main-candidate-rescan.yml", "panel-scout"),
           ("main-candidate-rescan.yml", "panel-google"),  # the release.yml promotion job (scans) is gone: Check holds no secret (PR 3), Release is the release job (PR 4)
           # the records sweep (handoff 0681): mints the auditor App's token (contents write, this repository) to add
           # the vendored tree and provenance records to a dependency-bump branch; the agent environment keeps it
           # on main
           ("dependabot-reviewer.yml", "vendor-records"),
           # the release's merge job (REQ-REL-017-AC15): merges the tagged commit into main and main into develop with the auditor App's token in the agent environment;
           # no other job of release.yml holds the App's secrets: merge, and cut (the hotfix start pushes its signed tag, REQ-REL-018-AC3)
           ("release.yml", "merge"), ("release.yml", "cut")}
found = set()
for f in sorted(glob.glob(os.path.join(tree, ".github/workflows/*.y*ml"))):
    name = os.path.basename(f)
    w = d if name == "go-freshness.yml" else yaml.load(open(f), Loader=yaml.BaseLoader)   # the judged copy
    # conservative (Codex #157 r3/r4): environment names are case-insensitive and an expression-valued one may be agent;
    # expressions are case-insensitive and allow whitespace
    # (toJson, SECRETS[...]); a workflow-level env/defaults reaches every job, so each job is judged with it
    def text_of(o):     # the raw strings (keys and values): json.dumps would escape tabs/newlines past \s* (r5)
        if isinstance(o, dict):
            return " ".join(text_of(k) + " " + text_of(v) for k, v in o.items())
        if isinstance(o, list):
            return " ".join(text_of(x) for x in o)
        return str(o)
    wf_text = " " + text_of({k: (w or {}).get(k) for k in ("env", "defaults")})
    for j, v in ((w or {}).get("jobs") or {}).items():
        t = text_of(v) + wf_text + " " + json.dumps(v)
        env = v.get("environment")
        env_name = env.get("name") if isinstance(env, dict) else env
        if (isinstance(env_name, str) and env_name.strip().lower() == "agent") or (isinstance(env_name, str) and "${{" in env_name) \
                or re.search(r"(?i)auditor_app", t) or "create-github-app-token" in t \
                or re.search(r"(?i)tojson\s*\(\s*secrets\s*\)", t) or re.search(r"(?i)secrets\s*\[", t) \
                or v.get("secrets") == "inherit":
            found.add((name, j))
if found != ALLOWED:
    bad.append("the App's credential consumers changed: added %s, removed %s" % (sorted(found - ALLOWED), sorted(ALLOWED - found)))
jobs = d.get("jobs") or {}
if sorted(jobs) != ["check"]:      # REQ-UAT-001-AC6: no persona job here (persona-uat.yml holds them); the file keeps its freshness job only
    bad.append("jobs other than check: %s" % sorted(jobs))
if d.get("env") or d.get("defaults"):
    bad.append("a workflow-level env/defaults reaches the privileged job")
for j, v in jobs.items():
    if j == "check":
        continue
    t = json.dumps(v)
    if "secrets" in t or "app-token" in t or "create-github-app-token" in t or v.get("environment") or "check" in str(v.get("needs", "")):
        bad.append("job %s touches secrets, the App token, the environment or the check job's outputs" % j)
c = (d.get("jobs") or {}).get("check") or {}
if c.get("permissions") != {"contents": "read"}:
    bad.append("the check job's own token is not read-only: %s" % c.get("permissions"))
if c.get("environment") != "agent":
    bad.append("the check job is not in the main-only agent environment")
steps = c.get("steps") or []
mint = [s for s in steps if str(s.get("uses", "")).startswith("actions/create-github-app-token@")]
want = {"app-id": "${{ secrets.AUDITOR_APP_ID }}", "private-key": "${{ secrets.AUDITOR_APP_PRIVATE_KEY }}",
        "repositories": "cache", "permission-contents": "write", "permission-pull-requests": "write"}
if len(mint) != 1 or mint[0].get("with") != want or mint[0].get("id") != "app-token":
    bad.append("the App token is not minted exactly as the auditor scopes it: %s" % [s.get("with") for s in mint])
users = [s for s in steps if "steps.app-token.outputs.token" in str(s)]
if [s.get("name") for s in users] != ["open (or recover) the bump PR"]:
    bad.append("the App token reaches a step other than the bump step: %s" % [s.get("name") for s in users])
co = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")]
if not co or (co[0].get("with") or {}).get("persist-credentials") != "false":
    bad.append("the checkout keeps a credential")
trig = d.get("on") or d.get(True) or {}
sched = trig.get("schedule") if isinstance(trig, dict) else None
if sched != [{"cron": "23 6 * * *"}]:      # REQ-UAT-001-AC6: no file has a persona cron any more (persona tests run only at code promotion); this file keeps the daily freshness cron alone
    bad.append("AC25: the schedule is not exactly the daily freshness cron (cron 23 6 * * *): %s" % sched)
if sorted(trig) != ["schedule", "workflow_dispatch"]:
    bad.append("AC25: go-freshness.yml triggers are not schedule and workflow_dispatch only: %s" % sorted(trig))
for f in sorted(glob.glob(os.path.join(tree, ".github/workflows/*.y*ml"))):      # REQ-UAT-001-AC6: no workflow file has a persona cron; persona-uat.yml has no schedule at all
    w_ = yaml.load(open(f), Loader=yaml.BaseLoader) or {}
    on_ = w_.get("on") if isinstance(w_.get("on"), dict) else {}
    if "43 6 * * 1" in [c.get("cron") for c in (on_.get("schedule") or []) if isinstance(c, dict)]:
        bad.append("AC25: %s has the Monday persona cron: no file has a persona cron any more" % os.path.basename(f))
    if os.path.basename(f) == "persona-uat.yml" and "schedule" in on_:
        bad.append("AC25: persona-uat.yml has a schedule trigger: the persona tests run only at code promotion, never on a timer")
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}
case_() {
  local f="$work/$1.yml" t="${4:-$root}"
  cp "$root/.github/workflows/go-freshness.yml" "$f"
  if [ -n "$3" ]; then python3 - "$f" "$3" <<'PY'
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False)
PY
  fi
  if out=$(judge "$f" "$t"); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS $1 → $got ($out)"
  else failn=$((failn+1)); echo "FAIL $1 → $got, want $2 ($out)"; fi
}
C='d["jobs"]["check"]'
MINT="[s for s in $C['steps'] if str(s.get('uses','')).startswith('actions/create-github-app-token@')][0]"
case_ real                   ok  ""
case_ job-token-writes       bad "$C['permissions']['contents'] = 'write'"
case_ no-environment         bad "$C.pop('environment')"
case_ app-widened-checks     bad "$MINT['with']['permission-checks'] = 'write'"
case_ app-all-repos          bad "$MINT['with'].pop('repositories')"
case_ token-to-compare-step  bad "[s.setdefault('env', {}).__setitem__('GH_TOKEN', '\${{ steps.app-token.outputs.token }}') for s in $C['steps'] if s.get('id') == 'cmp']"
case_ checkout-keeps-cred    bad "[s.setdefault('with', {}).__setitem__('persist-credentials', 'true') for s in $C['steps'] if str(s.get('uses','')).startswith('actions/checkout@')]"
# Codex #345 r4: overlapping runs, the daily schedule itself, and a stop that is allowed to continue
case_ schedule-emptied        bad "d['on']['schedule'] = []"
case_ schedule-other-cron     bad "d['on']['schedule'] = [{'cron': '23 6 * * 1'}]"
# Codex #157 r1's surviving mutations
case_ second-checkout-cred   bad "$C['steps'].append({'uses': 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1', 'with': {'token': '\${{ steps.app-token.outputs.token }}', 'persist-credentials': 'true'}})"
case_ another-agent-job      bad "d['jobs']['x'] = {'runs-on': 'ubuntu-latest', 'environment': 'agent', 'steps': [{'uses': 'actions/create-github-app-token@bcd2ba49218906704ab6c1aa796996da409d3eb1', 'with': {'permission-checks': 'write'}}]}"
case_ key-through-outputs    bad "$C['outputs'] = {'k': '\${{ secrets.AUDITOR_APP_PRIVATE_KEY }}'}; d['jobs']['extra'] = {'needs': 'check', 'runs-on': 'ubuntu-latest', 'steps': []}"
case_ persona-job-back       bad "d['jobs']['persona-uat'] = {'runs-on': 'ubuntu-24.04', 'environment': 'persona-uat', 'steps': []}"
case_ weekly-persona-cron-back bad "d['on']['schedule'].append({'cron': '43 6 * * 1'})"
case_ workflow-env           bad "d['env'] = {'INPUT_PERMISSION-checks': 'write'}"
mk_tree() { local t="$work/tree-$1"; mkdir -p "$t/.github/workflows"; cp "$root"/.github/workflows/*.yml "$t/.github/workflows/"; echo "$t"; }
t=$(mk_tree sidecar); printf 'on: workflow_dispatch\njobs:\n  x:\n    runs-on: ubuntu-latest\n    environment: agent\n    steps:\n      - uses: actions/create-github-app-token@bcd2ba49218906704ab6c1aa796996da409d3eb1\n        with:\n          app-id: ${{ secrets.AUDITOR_APP_ID }}\n          permission-checks: write\n' > "$t/.github/workflows/probe-sidecar.yml"
case_ sidecar-workflow       bad "" "$t"
t=$(mk_tree third-release-job); printf '\n  third-app-job:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo "$ID"\n        env:\n          ID: ${{ secrets.AUDITOR_APP_ID }}\n' >> "$t/.github/workflows/release.yml"
case_ third-release-job-app-id bad "" "$t"
t=$(mk_tree tojson); printf 'on: push\njobs:\n  y:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n        env:\n          S: ${{ toJSON(secrets) }}\n' > "$t/.github/workflows/dump.yml"
case_ secrets-dump-elsewhere bad "" "$t"
# Codex #157 r3 (SEC-157-02 B): an expression-valued environment with toJson (any case); a workflow-level secret env
t=$(mk_tree expr-env); printf 'on: workflow_dispatch\njobs:\n  x:\n    runs-on: ubuntu-latest\n    environment:\n      name: ${{ '"'"'agent'"'"' }}\n    steps:\n      - run: echo hi\n        env:\n          S: ${{ toJson(secrets) }}\n' > "$t/.github/workflows/probe-sidecar.yml"
case_ expr-env-tojson        bad "" "$t"
t=$(mk_tree wf-env-secret); printf 'on: workflow_dispatch\nenv:\n  K: ${{ secrets.AUDITOR_APP_PRIVATE_KEY }}\njobs:\n  x:\n    runs-on: ubuntu-latest\n    environment: ${{ '"'"'agent'"'"' }}\n    steps:\n      - run: echo hi\n' > "$t/.github/workflows/probe-sidecar2.yml"
case_ workflow-env-secret    bad "" "$t"
t=$(mk_tree secrets-index); printf 'on: push\njobs:\n  y:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n        env:\n          K: ${{ SECRETS['"'"'AUDITOR_APP_ID'"'"'] }}\n' > "$t/.github/workflows/idx.yml"
case_ secrets-index-upper    bad "" "$t"
# Codex #157 r4 (SEC-157-02 B, round 5): environment names are case-insensitive; expression functions allow whitespace
t=$(mk_tree env-upper); printf 'on: workflow_dispatch\njobs:\n  x:\n    runs-on: ubuntu-latest\n    environment: AGENT\n    steps:\n      - run: echo hi\n        env:\n          S: ${{ toJson (secrets) }}\n' > "$t/.github/workflows/probe-sidecar.yml"
case_ env-name-upper         bad "" "$t"
t=$(mk_tree env-mixed); printf 'on: workflow_dispatch\njobs:\n  x:\n    runs-on: ubuntu-latest\n    environment:\n      name: AgEnT\n    steps:\n      - run: echo hi\n' > "$t/.github/workflows/probe-sidecar.yml"
case_ env-name-mapped-mixed  bad "" "$t"
t=$(mk_tree tojson-space); printf 'on: push\njobs:\n  y:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n        env:\n          S: ${{ toJSON  (  secrets  ) }}\n' > "$t/.github/workflows/dump2.yml"
case_ tojson-whitespace      bad "" "$t"
# Codex #157 r5 (pass 5b): a tab or a newline inside the expression (json.dumps escaped them past the match)
t=$(mk_tree tojson-tab); printf 'on: push\njobs:\n  y:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n        env:\n          S: "${{ toJson\t(secrets) }}"\n' > "$t/.github/workflows/dump3.yml"
case_ tojson-tab             bad "" "$t"
t=$(mk_tree tojson-newline); printf 'on: push\njobs:\n  y:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n        env:\n          S: |-\n            ${{ toJson\n            (secrets) }}\n' > "$t/.github/workflows/dump4.yml"
case_ tojson-newline         bad "" "$t"
# REQ-UAT-001-AC6: a persona cron in any file of the tree, or a schedule on persona-uat.yml, is refused (the tree's own files are judged)
for pc in "persona-uat.yml|d['on']['schedule'] = [{'cron': '43 6 * * 1'}]|persona-cron-back-in-persona-file" "persona-uat.yml|d['on']['schedule'] = [{'cron': '5 4 * * *'}]|persona-file-any-schedule" \
          "release.yml|d['on']['schedule'] = [{'cron': '43 6 * * 1'}]|persona-cron-in-release"; do
  IFS='|' read -r pf pe pn <<< "$pc"
  t=$(mk_tree "$pn")
  python3 - "$t/.github/workflows/$pf" "$pe" <<'PY'
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False, width=100000)
PY
  case_ "$pn" bad "" "$t"
done
echo "go-freshness-wiring: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
