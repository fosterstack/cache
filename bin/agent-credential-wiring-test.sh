#!/usr/bin/env bash
# proves: REQ-UAT-001-AC6
# The App's credential: the jobs that may reach the agent environment, the App's secrets or the token action are exactly the listed ones, in any workflow file
# of the tree; no workflow file has a persona cron and persona-uat.yml has no schedule. The real tree must pass; each mutated copy must be caught.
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
ALLOWED = {("auditor.yml", "audit"),
           ("auditor.yml", "panel-probe"), ("wolfi-refresh.yml", "refresh"),
           ("main-candidate-rescan.yml", "panel-scout"),
           ("main-candidate-rescan.yml", "panel-google"),  # the release.yml promotion job (scans) is gone: Check holds no secret (PR 3), Release is the release job (PR 4)
           # the records sweep (handoff 0681), moved from the removed dependabot-reviewer.yml with the same power: mints the
           # auditor App's token (contents write, this repository) to add the vendored tree and provenance records to a
           # dependency-bump branch; schedule only, on the default branch, in the agent environment
           ("auditor.yml", "vendor-records"),
           # release.yml's cut job (the hotfix start pushes its signed tag, REQ-REL-018-AC3); the merge job is no longer here: it has its own App in the environment release-merge (REQ-REL-017-AC15)
           ("release.yml", "cut"),
           # the release's scan job (REQ-REL-017-AC18): scans in the environment agent because Google is reached only through the
           # workload identity from main and the environment agent (docs/ratify/2026-10-02-scanner-panel-rules.md rule 2;
           # docs/ratify/2026-12-06-scanners-by-stage.md)
           ("release.yml", "scan"),
           # Promote's cut job: opens the release branch and the VERSION bump pull request with the auditor App's token (v0.4 piece 6)
           ("promote.yml", "cut")}
found = set()
found_rm = set()
RM_ALLOWED = {("release.yml", "merge")}   # REQ-REL-017-AC15: the only job that names the environment release-merge or its two secrets
for f in sorted(glob.glob(os.path.join(tree, ".github/workflows/*.y*ml"))):
    name = os.path.basename(f)
    w = d if name == "wolfi-refresh.yml" else yaml.load(open(f), Loader=yaml.BaseLoader)   # the judged copy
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
        if (isinstance(env_name, str) and "release-merge" in env_name.lower()) \
                or re.search(r"(?i)release_merge_app", t) \
                or re.search(r"(?i)tojson\s*\(\s*secrets\s*\)", t) or re.search(r"(?i)secrets\s*\[", t) \
                or v.get("secrets") == "inherit":
            found_rm.add((name, j))
        # the merge job's token action is judged by the release-merge check above: it holds the agent credential only by naming agent or the AUDITOR secrets
        token = "create-github-app-token" in t and (name, j) != ("release.yml", "merge")
        if (isinstance(env_name, str) and env_name.strip().lower() == "agent") or (isinstance(env_name, str) and "${{" in env_name) \
                or re.search(r"(?i)auditor_app", t) or token \
                or re.search(r"(?i)tojson\s*\(\s*secrets\s*\)", t) or re.search(r"(?i)secrets\s*\[", t) \
                or v.get("secrets") == "inherit":
            found.add((name, j))
if found != ALLOWED:
    bad.append("the App's credential consumers changed: added %s, removed %s" % (sorted(found - ALLOWED), sorted(ALLOWED - found)))
if found_rm != RM_ALLOWED:
    bad.append("the release-merge credential consumers changed: added %s, removed %s" % (sorted(found_rm - RM_ALLOWED), sorted(RM_ALLOWED - found_rm)))
if d.get("env") or d.get("defaults"):
    bad.append("a workflow-level env/defaults reaches the privileged job")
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
  cp "$root/.github/workflows/wolfi-refresh.yml" "$f"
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
case_ real                   ok  ""
# Codex #157 r1's surviving mutations
case_ another-agent-job      bad "d['jobs']['x'] = {'runs-on': 'ubuntu-latest', 'environment': 'agent', 'steps': [{'uses': 'actions/create-github-app-token@bcd2ba49218906704ab6c1aa796996da409d3eb1', 'with': {'permission-checks': 'write'}}]}"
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
# REQ-REL-017-AC15: only release.yml/merge names the environment release-merge or its two secrets, in any spelling; merge no longer reaches agent or the AUDITOR secrets
t=$(mk_tree rm-second-env); printf 'on: workflow_dispatch\njobs:\n  x:\n    runs-on: ubuntu-latest\n    environment: release-merge\n    steps:\n      - run: echo hi\n' > "$t/.github/workflows/probe-rm.yml"
case_ rm-second-job-env      bad "" "$t"
t=$(mk_tree rm-env-upper); printf 'on: workflow_dispatch\njobs:\n  x:\n    runs-on: ubuntu-latest\n    environment: Release-Merge\n    steps:\n      - run: echo hi\n' > "$t/.github/workflows/probe-rm.yml"
case_ rm-env-upper           bad "" "$t"
t=$(mk_tree rm-env-mapped); printf 'on: workflow_dispatch\njobs:\n  x:\n    runs-on: ubuntu-latest\n    environment:\n      name: RELEASE-MERGE\n    steps:\n      - run: echo hi\n' > "$t/.github/workflows/probe-rm.yml"
case_ rm-env-mapped-upper    bad "" "$t"
t=$(mk_tree rm-env-expr); printf 'on: workflow_dispatch\njobs:\n  x:\n    runs-on: ubuntu-latest\n    environment: ${{ '"'"'release-merge'"'"' }}\n    steps:\n      - run: echo hi\n' > "$t/.github/workflows/probe-rm.yml"
case_ rm-env-expression      bad "" "$t"
t=$(mk_tree rm-second-id); printf 'on: push\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo "$ID"\n        env:\n          ID: ${{ secrets.RELEASE_MERGE_APP_ID }}\n' > "$t/.github/workflows/probe-rm.yml"
case_ rm-second-job-app-id   bad "" "$t"
t=$(mk_tree rm-second-key); printf 'on: push\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo "$K"\n        env:\n          K: ${{ secrets.RELEASE_MERGE_APP_PRIVATE_KEY }}\n' > "$t/.github/workflows/probe-rm.yml"
case_ rm-second-job-key      bad "" "$t"
t=$(mk_tree rm-secret-lower); printf 'on: push\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo "$K"\n        env:\n          K: ${{ secrets.release_merge_app_private_key }}\n' > "$t/.github/workflows/probe-rm.yml"
case_ rm-secret-lowercase    bad "" "$t"
t=$(mk_tree rm-secrets-index); printf 'on: push\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n        env:\n          K: ${{ secrets['"'"'RELEASE_MERGE_APP_ID'"'"'] }}\n' > "$t/.github/workflows/probe-rm.yml"
case_ rm-secrets-index       bad "" "$t"
t=$(mk_tree rm-wf-env); printf 'on: push\nenv:\n  K: ${{ secrets.RELEASE_MERGE_APP_PRIVATE_KEY }}\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n' > "$t/.github/workflows/probe-rm.yml"
case_ rm-workflow-env-secret bad "" "$t"
t=$(mk_tree rm-other-release-job); printf '\n  third-rm-job:\n    runs-on: ubuntu-24.04\n    environment: release-merge\n    steps:\n      - run: echo hi\n' >> "$t/.github/workflows/release.yml"
case_ rm-second-job-in-release bad "" "$t"
for mc in "merge-still-agent|d['jobs']['merge']['environment'] = 'agent'" \
          "merge-still-auditor-id|d['jobs']['merge']['steps'].append({'run': 'echo x', 'env': {'K': '\${{ secrets.AUDITOR_APP_ID }}'}})" \
          "merge-still-auditor-key|d['jobs']['merge']['steps'].append({'run': 'echo x', 'env': {'K': '\${{ secrets.AUDITOR_APP_PRIVATE_KEY }}'}})"; do
  IFS='|' read -r mn me <<< "$mc"
  t=$(mk_tree "$mn")
  python3 - "$t/.github/workflows/release.yml" "$me" <<'PY'
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False, width=100000)
PY
  case_ "$mn" bad "" "$t"
done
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
echo "agent-credential-wiring: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
