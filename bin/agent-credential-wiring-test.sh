#!/usr/bin/env bash
# proves: REQ-UAT-001-AC6
# The App's credential: the jobs that may reach the agent environment, the App's secrets or the token action are exactly
# the
# listed ones, in any workflow file of the tree; no workflow file has a persona cron and persona-uat.yml has no
# schedule.
# The real tree must pass; each mutated copy of the tree must be caught, and each is caught only when the judge prints
# the one
# diagnostic line named for it: a Python error is never a catch.
# The table (the jobs the tree has): ci.yml none; release.yml `scan` (environment agent), `merge` (environment
# release-merge, the
# release-merge App's secrets) and `sign-and-publish` (environment sign, the KMS identity and the registry secrets, no
# App
# secret, so it is not in the table of App consumers); promote.yml `cut` (the auditor App's token); wolfi-refresh.yml
# `refresh`.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0
judge() { python3 - "$1" "${2:-$root}" <<'PY'
import glob, json, os, re, sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)
tree = sys.argv[2]
bad = []
# Repository-wide, the jobs that may reach the agent environment, the App's secrets, the token action, every secret
# (toJSON) or inherited secrets are exactly these; a new consumer must come through review and be listed.
ALLOWED = {("wolfi-refresh.yml", "refresh"),
           # the release's scan job scans in the environment agent: Google is reached only through the workload identity
           # from main and the environment agent (docs/ratify/2026-10-02-scanner-panel-rules.md rule 2)
           ("release.yml", "scan"),
           # Promote's cut job opens the release branch and the VERSION bump pull request with the auditor App's token
           ("promote.yml", "cut")}
# the only job that names the environment release-merge or its two secrets
RM_ALLOWED = {("release.yml", "merge")}
# matches "${{ toJson  (secrets) }}", refuses "${{ toJson(github) }}"
TOJSON = re.compile(r"(?i)tojson\s*\(\s*secrets\s*\)")
# matches "SECRETS['X']", refuses "secrets.X"
SECRETS_INDEX = re.compile(r"(?i)secrets\s*\[")
found = set()
found_rm = set()
for f in sorted(glob.glob(os.path.join(tree, ".github/workflows/*.y*ml"))):
    name = os.path.basename(f)
    w = d if name == "wolfi-refresh.yml" else yaml.load(open(f), Loader=yaml.BaseLoader)   # the judged copy
    # environment names are case-insensitive and an expression-valued one may be agent; expressions are case-insensitive
    # and allow whitespace (toJson, SECRETS[...]); a workflow-level env/defaults reaches every job, so each job is
    # judged with it
    def text_of(o):     # the raw strings (keys and values): json.dumps would escape tabs and newlines past \s*
        if isinstance(o, dict):
            return " ".join(text_of(k) + " " + text_of(v) for k, v in o.items())
        if isinstance(o, list):
            return " ".join(text_of(x) for x in o)
        return str(o)
    wf_text = " " + text_of({k: (w or {}).get(k) for k in ("env", "defaults")})
    for j, v in ((w or {}).get("jobs") or {}).items():
        t = text_of(v) + wf_text + " " + json.dumps(v)
        low = t.lower()
        env = v.get("environment")
        env_name = env.get("name") if isinstance(env, dict) else env
        any_secret = TOJSON.search(t) or SECRETS_INDEX.search(t) or v.get("secrets") == "inherit"
        is_str = isinstance(env_name, str)
        if (is_str and "release-merge" in env_name.lower()) or "release_merge_app" in low or any_secret:
            found_rm.add((name, j))
        # the merge job's token action is judged by the release-merge check above: it holds the agent credential only by
        # naming agent or the AUDITOR secrets
        token = "create-github-app-token" in t and (name, j) != ("release.yml", "merge")
        if (is_str and env_name.strip().lower() == "agent") or (is_str and "${{" in env_name) \
                or "auditor_app" in low or token or any_secret:
            found.add((name, j))
if found != ALLOWED:
    bad.append("the App's credential consumers changed: added %s, removed %s"
               % (sorted(found - ALLOWED), sorted(ALLOWED - found)))
if found_rm != RM_ALLOWED:
    bad.append("the release-merge credential consumers changed: added %s, removed %s"
               % (sorted(found_rm - RM_ALLOWED), sorted(RM_ALLOWED - found_rm)))
if d.get("env") or d.get("defaults"):
    bad.append("a workflow-level env/defaults reaches the privileged job")
# no file has a persona cron; persona-uat.yml has no schedule
for f in sorted(glob.glob(os.path.join(tree, ".github/workflows/*.y*ml"))):
    w_ = yaml.load(open(f), Loader=yaml.BaseLoader) or {}
    on_ = w_.get("on") if isinstance(w_.get("on"), dict) else {}
    if "43 6 * * 1" in [c.get("cron") for c in (on_.get("schedule") or []) if isinstance(c, dict)]:
        bad.append("AC25: %s has the Monday persona cron: no file has a persona cron any more" % os.path.basename(f))
    if os.path.basename(f) == "persona-uat.yml" and "schedule" in on_:
        bad.append("AC25: persona-uat.yml has a schedule trigger: the persona tests run only at code promotion")
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}
# mutate FILE PATH JSON: sets the YAML key at PATH (dots between keys) to the JSON value, creating the keys on the way;
# a last key that ends in + appends the value to that list instead
mutate() {
  python3 - "$1" "$2" "$3" <<'PY'
import json, sys, yaml
p, path, value = sys.argv[1], sys.argv[2].split("."), json.loads(sys.argv[3])
d = yaml.load(open(p), Loader=yaml.BaseLoader)
node = d
for k in path[:-1]:
    node = node.setdefault(k, {})
last = path[-1]
if last.endswith("+"):
    node.setdefault(last[:-1], []).append(value)
else:
    node[last] = value
yaml.safe_dump(d, open(p, "w"), sort_keys=False, width=100000)
PY
}
# verdict NAME WANT-OUTCOME WANT-LINE [TREE]: judges the tree (default: the real one) with the wolfi-refresh.yml copy
# $work/NAME.yml;
# WANT-LINE is the one diagnostic the judge must print for a bad case, as a substring of its output
verdict() {
  local out got
  if out=$(judge "$work/$1.yml" "${4:-$root}"); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ] \
    && { [ "$2" = ok ] \
    || [[ "$out" == *"$3"* ]]
  }
  then pass=$((pass + 1))
  echo "PASS $1 -> $got ($out)"
  else failn=$((failn + 1)); echo "FAIL $1 -> $got, want $2 with '$3' ($out)"; fi
}
# mk_tree NAME: a copy of the tree's workflow files; prints its folder
mk_tree() { local t="$work/tree-$1"
mkdir -p "$t/.github/workflows"
cp "$root"/.github/workflows/*.yml "$t/.github/workflows/"
echo "$t"
}
# probe NAME WANT-LINE: the tree plus the workflow file on stdin as .github/workflows/probe.yml; it must be refused with
# WANT-LINE
probe() {
  local t; t=$(mk_tree "$1"); cat > "$t/.github/workflows/probe.yml"
  cp "$root/.github/workflows/wolfi-refresh.yml" "$work/$1.yml"
  verdict "$1" bad "$2" "$t"
}
# mutate_wolfi NAME PATH JSON WANT-LINE: the real tree, with the wolfi-refresh.yml copy changed
mutate_wolfi() {
  cp "$root/.github/workflows/wolfi-refresh.yml" "$work/$1.yml"; mutate "$work/$1.yml" "$2" "$3"
  verdict "$1" bad "$4"
}
# mutate_tree NAME FILE PATH JSON WANT-LINE: a copy of the tree with the workflow FILE changed
mutate_tree() {
  local t; t=$(mk_tree "$1")
  cp "$root/.github/workflows/wolfi-refresh.yml" "$work/$1.yml"; mutate "$t/.github/workflows/$2" "$3" "$4"
  verdict "$1" bad "$5" "$t"
}
app_added() { echo "the App's credential consumers changed: added [('$1', '$2')]"; }
rm_added() { echo "the release-merge credential consumers changed: added [('$1', '$2')]"; }
TOKEN_ACTION=actions/create-github-app-token@bcd2ba49218906704ab6c1aa796996da409d3eb1
ONE='{"runs-on": "ubuntu-latest", "environment": "agent", "steps": [{"uses": "'$TOKEN_ACTION'",
  "with": {"permission-checks": "write"}}]}'

cp "$root/.github/workflows/wolfi-refresh.yml" "$work/real.yml"; verdict real ok ""
mutate_wolfi another-agent-job jobs.x "$ONE" "$(app_added wolfi-refresh.yml x)"
mutate_wolfi workflow-env env '{"INPUT_PERMISSION-checks": "write"}' \
  "a workflow-level env/defaults reaches the privileged job"
probe sidecar-workflow "$(app_added probe.yml x)" <<'Y'
on: workflow_dispatch
jobs:
  x:
    runs-on: ubuntu-latest
    environment: agent
    steps:
      - uses: actions/create-github-app-token@bcd2ba49218906704ab6c1aa796996da409d3eb1
        with:
          app-id: ${{ secrets.AUDITOR_APP_ID }}
          permission-checks: write
Y
mutate_tree third-release-job-app-id release.yml jobs.third-app-job \
  '{"runs-on": "ubuntu-24.04", "steps": [{"run": "echo $ID", "env": {"ID": "${{ secrets.AUDITOR_APP_ID }}"}}]}' \
  "$(app_added release.yml third-app-job)"
mutate_tree sign-and-publish-app-secret release.yml jobs.sign-and-publish.steps+ \
  '{"run": "echo $ID", "env": {"ID": "${{ secrets.AUDITOR_APP_ID }}"}}' "$(app_added release.yml sign-and-publish)"
probe secrets-dump-elsewhere "$(app_added probe.yml y)" <<'Y'
on: push
jobs:
  y:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
        env:
          S: ${{ toJSON(secrets) }}
Y
# an expression-valued environment, the environment name in any case, a workflow-level secret
probe expr-env-tojson "$(app_added probe.yml x)" <<'Y'
on: workflow_dispatch
jobs:
  x:
    runs-on: ubuntu-latest
    environment:
      name: ${{ 'agent' }}
    steps:
      - run: echo hi
        env:
          S: ${{ toJson(secrets) }}
Y
probe workflow-env-secret "$(app_added probe.yml x)" <<'Y'
on: workflow_dispatch
env:
  K: ${{ secrets.AUDITOR_APP_PRIVATE_KEY }}
jobs:
  x:
    runs-on: ubuntu-latest
    environment: ${{ 'agent' }}
    steps:
      - run: echo hi
Y
probe secrets-index-upper "$(app_added probe.yml y)" <<'Y'
on: push
jobs:
  y:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
        env:
          K: ${{ SECRETS['AUDITOR_APP_ID'] }}
Y
probe env-name-upper "$(app_added probe.yml x)" <<'Y'
on: workflow_dispatch
jobs:
  x:
    runs-on: ubuntu-latest
    environment: AGENT
    steps:
      - run: echo hi
Y
probe env-name-mapped-mixed "$(app_added probe.yml x)" <<'Y'
on: workflow_dispatch
jobs:
  x:
    runs-on: ubuntu-latest
    environment:
      name: AgEnT
    steps:
      - run: echo hi
Y
probe tojson-whitespace "$(app_added probe.yml y)" <<'Y'
on: push
jobs:
  y:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
        env:
          S: ${{ toJSON  (  secrets  ) }}
Y
# a tab or a newline inside the expression
printf 'on: push\njobs:\n  y:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n        env:\n' \
  > "$work/tab.yml"
printf '          S: "${{ toJson\t(secrets) }}"\n' >> "$work/tab.yml"
cat "$work/tab.yml" \
  | probe tojson-tab "$(app_added probe.yml y)"
probe tojson-newline "$(app_added probe.yml y)" <<'Y'
on: push
jobs:
  y:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
        env:
          S: |-
            ${{ toJson
            (secrets) }}
Y
# only release.yml/merge names the environment release-merge or its two secrets, in any spelling
for env in 'release-merge' 'Release-Merge' "\${{ 'release-merge' }}"; do
  probe "rm-env-$env" "$(rm_added probe.yml x)" <<Y
on: workflow_dispatch
jobs:
  x:
    runs-on: ubuntu-latest
    environment: $env
    steps:
      - run: echo hi
Y
done
probe rm-env-mapped-upper "$(rm_added probe.yml x)" <<'Y'
on: workflow_dispatch
jobs:
  x:
    runs-on: ubuntu-latest
    environment:
      name: RELEASE-MERGE
    steps:
      - run: echo hi
Y
for sec in RELEASE_MERGE_APP_ID RELEASE_MERGE_APP_PRIVATE_KEY release_merge_app_private_key; do
  probe "rm-secret-$sec" "$(rm_added probe.yml x)" <<Y
on: push
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
        env:
          K: \${{ secrets.$sec }}
Y
done
probe rm-secrets-index "$(rm_added probe.yml x)" <<'Y'
on: push
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
        env:
          K: ${{ secrets['RELEASE_MERGE_APP_ID'] }}
Y
probe rm-workflow-env-secret "$(rm_added probe.yml x)" <<'Y'
on: push
env:
  K: ${{ secrets.RELEASE_MERGE_APP_PRIVATE_KEY }}
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
Y
mutate_tree rm-second-job-in-release release.yml jobs.third-rm-job \
  '{"runs-on": "ubuntu-24.04", "environment": "release-merge", "steps": [{"run": "echo hi"}]}' \
  "$(rm_added release.yml third-rm-job)"
# the merge job no longer reaches agent or the AUDITOR secrets
mutate_tree merge-still-agent release.yml jobs.merge.environment '"agent"' "$(app_added release.yml merge)"
mutate_tree merge-still-auditor-id release.yml jobs.merge.steps+ \
  '{"run": "echo x", "env": {"K": "${{ secrets.AUDITOR_APP_ID }}"}}' "$(app_added release.yml merge)"
mutate_tree merge-still-auditor-key release.yml jobs.merge.steps+ \
  '{"run": "echo x", "env": {"K": "${{ secrets.AUDITOR_APP_PRIVATE_KEY }}"}}' "$(app_added release.yml merge)"
# no persona cron in any file of the tree, and no schedule on persona-uat.yml
mutate_tree persona-cron-back-in-persona-file persona-uat.yml on.schedule '[{"cron": "43 6 * * 1"}]' \
  "AC25: persona-uat.yml has the Monday persona cron"
mutate_tree persona-file-any-schedule persona-uat.yml on.schedule '[{"cron": "5 4 * * *"}]' \
  "AC25: persona-uat.yml has a schedule trigger"
mutate_tree persona-cron-in-release release.yml on.schedule '[{"cron": "43 6 * * 1"}]' \
  "AC25: release.yml has the Monday persona cron"
echo "agent-credential-wiring: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
