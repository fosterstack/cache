#!/usr/bin/env bash
# proves: REQ-UAT-001-AC6, REQ-REL-017-AC15, REQ-REL-011-AC1, REQ-SCAN-015-AC1, REQ-CHAIN-007-AC2, REQ-REL-011-AC3
# The one credential table: who may hold what in the workflows of this tree. The real tree must pass each rule;
# a mutated copy of it (a new consumer, the same in another spelling, a sidecar file, a build step added) must not.
#   R1 the agent environment, the auditor App's secrets, the token action, every-secret forms: the "app" rows
#   R2 the environment release-merge and its two secrets: the "merge" row
#   R3 no workflow-level env or defaults block carries a credential to a job
#   R4 a job holding a credential never builds or compiles
#   R5 ci.yml is never callable: its only trigger is push and nothing names it in a `uses:`
#   R6 packages: write and the registry credentials: the "registry" rows; only the "sign" rows are in the
#      environment sign
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d -t credential-wiring.XXXXXX); trap 'rm -rf "$work"' EXIT
pass=0 failn=0

# kind | workflow file | job | why it holds it. This is the only copy of the list in the tree.
export TABLE='
app      | wolfi-refresh.yml | refresh      | opens the refresh pull request with the auditor App token
app      | release.yml       | compare      | Google only via workload identity from main and the agent environment
app      | promote.yml       | promote      | opens the release branch and the VERSION bump pull request
merge    | release.yml       | merge        | merges the tagged commit with its own App (REQ-REL-017-AC15)
registry | release.yml       | compare      | pushes layouts to the private candidate registry; Docker Hub scout token
registry | release.yml       | sign-and-publish | publishes the images: the registry secrets and packages: write
registry | ci.yml            | candidate    | pushes the candidate images to the private package with the run token
registry | promote.yml       | promote      | deletes candidate package versions with the run token
registry | wolfi-refresh.yml | refresh      | stores the package archive by digest with the run token
sign     | release.yml       | sign-and-publish | signs with the KMS federation, makes the hotfix tag and publishes
'

judge() { python3 - "$1" <<'PY'
import glob, os, re, sys, yaml
tree = sys.argv[1]
table = [[c.strip() for c in l.split("|")] for l in os.environ["TABLE"].strip().splitlines()]
rows = lambda kind: {(f, j) for k, f, j, _ in table if k == kind}
bad = []

def load(path):                      # BaseLoader keeps every scalar a string: `on` stays `on`, no value is coerced
    return yaml.load(open(path, encoding="utf-8"), Loader=yaml.BaseLoader) or {}
def text_of(o):                      # raw keys and values: a tab or newline inside an expression stays visible
    if isinstance(o, dict):
        return " ".join(text_of(k) + " " + text_of(v) for k, v in o.items())
    if isinstance(o, list):
        return " ".join(text_of(x) for x in o)
    return str(o)
def env_name(j):
    e = j.get("environment")
    e = e.get("name") if isinstance(e, dict) else e
    return e.strip().lower() if isinstance(e, str) else ""

files = sorted(glob.glob(os.path.join(tree, ".github/workflows/*.y*ml")))
jobs = []                            # (file name, job name, workflow, job)
for f in files:
    w = load(f)
    for jn, j in (w.get("jobs") or {}).items():
        if isinstance(j, dict):
            jobs.append((os.path.basename(f), jn, w, j))

def perms(w, j):
    return j.get("permissions", w.get("permissions"))
def writes(w, j, key):
    p = perms(w, j)
    return p == "write-all" or (isinstance(p, dict) and p.get(key) == "write")
SECRET_FORM = r"(?i)tojson\s*\(\s*secrets\s*\)|secrets\s*\["

# R1: the agent environment (any case, or an expression, which may be agent), the auditor App's secrets,
# the token action, every secret at once. The merge job's own App token action is R2's, so the action alone is not
# counted there; its naming agent or the auditor secrets still is.
found = set()
for fn, jn, w, j in jobs:
    t = text_of(j)
    name = env_name(j)
    token = "create-github-app-token" in t and (fn, jn) != ("release.yml", "merge")
    if name == "agent" or "${{" in name or re.search(r"(?i)auditor_app", t) or token \
            or re.search(SECRET_FORM, t) or j.get("secrets") == "inherit":
        found.add((fn, jn))
if found != rows("app"):
    bad.append("R1 holders of the agent credential changed: added %s, removed %s"
               % (sorted(found - rows("app")), sorted(rows("app") - found)))

# R2: the environment release-merge and its two secrets
found = {(fn, jn) for fn, jn, w, j in jobs
         if "release-merge" in env_name(j) or re.search(r"(?i)release_merge_app", text_of(j))}
if found != rows("merge"):
    bad.append("R2 holders of release-merge changed: added %s, removed %s"
               % (sorted(found - rows("merge")), sorted(rows("merge") - found)))

# R3: a workflow-level env or defaults block reaches every job, so it may carry no secret or token
for f in files:
    w = load(f)
    t = text_of({k: w.get(k) for k in ("env", "defaults")})
    if re.search(r"(?i)\bsecrets\b|github\.token|GITHUB_TOKEN", t):
        bad.append("R3 %s: a workflow-level env/defaults block carries a credential" % os.path.basename(f))

# R4: a job that holds a credential never builds. Comment lines never count; `install-scanner.sh govulncheck`
# builds from source, so it counts, read after continuations are joined and quotes dropped. A tool word that
# starts with a variable cannot be read, so it counts too.
COMPILE = re.compile(r"\bgo\s+(?:install|build)\b|goreleaser/goreleaser-action|\bgoreleaser\s+(?:build|release)\b"
                     r"|\bdocker\s+(?:buildx\s+)?build\b|\bbuildx\s+(?:build|bake)\b|docker/build-push-action"
                     r"|docker/bake-action|\bmelange\s+build\b|\bapko\s+(?:build|publish)\b"
                     r"|\bcargo\s+(?:build|install)\b|\bmake\b|\bnpm\s+(?:run\s+)?build\b")
INSTALLER = re.compile(r"\binstall-scanner\.sh[ \t]+([^\s;&|)]+)")
def builds(step):
    t = (step.get("run") or "") + " " + (step.get("uses") or "") + " " + text_of(step.get("env") or {})
    t = "\n".join(l for l in t.split("\n") if not l.strip().startswith("#"))
    t = re.sub(r"\\\n[ \t]*", "", t)
    if COMPILE.search(t):
        return True
    return any(re.sub(r"['\"\\]", "", m).startswith(("govulncheck", "$")) for m in INSTALLER.findall(t))
def holds(w, j):
    return bool(re.search(r"\bsecrets\s*(?:\.|\[)", text_of(j)) or j.get("secrets") == "inherit"
                or j.get("environment") or writes(w, j, "id-token") or writes(w, j, "packages"))
for fn, jn, w, j in jobs:
    if holds(w, j):
        for s in j.get("steps") or []:
            if builds(s):
                bad.append("R4 %s/%s holds a credential and builds in the step %r" % (fn, jn, s.get("name") or s.get("uses") or "?"))
                break

# R5: ci.yml carries the scanner cloud identity, which is pinned to the file, so the file is never callable
ci = os.path.join(tree, ".github/workflows/ci.yml")
if not os.path.exists(ci):
    bad.append("R5 ci.yml is missing")
else:
    on = load(ci).get("on")
    triggers = set(on) if isinstance(on, (dict, list)) else {on}
    if triggers != {"push"} or "workflow_call" in open(ci, encoding="utf-8").read().lower():
        bad.append("R5 ci.yml has triggers other than push: %s" % sorted(map(str, triggers)))
def uses_values(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "uses" and isinstance(v, str):
                yield v
            else:
                yield from uses_values(v)
    elif isinstance(o, list):
        for x in o:
            yield from uses_values(x)
actions = [os.path.join(d, n) for d, _, ns in os.walk(os.path.join(tree, ".github/actions")) for n in ns
           if n.lower() in ("action.yml", "action.yaml")]
for f in files + actions:
    for u in uses_values(load(f)):
        if re.search(r"(?:^|/)ci\.ya?ml$", u.strip().split("@")[0].lower()):
            bad.append("R5 %s names ci.yml in a uses: %s" % (os.path.relpath(f, tree), u))

# R6: packages: write and the registry credentials; release's id-token; the environment sign
found = {(fn, jn) for fn, jn, w, j in jobs
         if writes(w, j, "packages") or re.search(r"\bDOCKERHUB_(?:USERNAME|TOKEN)\b", text_of(j))}
if found != rows("registry"):
    bad.append("R6 holders of packages: write or the registry credentials changed: added %s, removed %s"
               % (sorted(found - rows("registry")), sorted(rows("registry") - found)))
found = {(fn, jn) for fn, jn, w, j in jobs if "sign" in env_name(j)}
if found != rows("sign"):
    bad.append("R6 jobs in the environment sign changed: added %s, removed %s"
               % (sorted(found - rows("sign")), sorted(rows("sign") - found)))
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}

# One case: copy the workflows, run the edit command (words, no eval) inside the copy's workflow folder, judge the copy.
case_() {
  local name=$1 want=$2 t="$work/t-$1"; shift 2
  mkdir -p "$t/.github/workflows" "$t/.github/actions"
  cp "$root"/.github/workflows/*.yml "$t/.github/workflows/"
  (cd "$t/.github/workflows" && "$@")
  if out=$(judge "$t"); then got=ok; else got=bad; fi
  if [ "$got" = "$want" ]; then pass=$((pass+1)); echo "PASS $name -> $got ($out)"
  else failn=$((failn+1)); echo "FAIL $name -> $got, want $want ($out)"; fi
  rm -rf "$t"
}
nothing() { :; }
# yaml_edit FILE 'python statement on d': change one workflow file as data
yaml_edit() { python3 - "$1" "$2" <<'PY'
import os, sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)
exec(sys.argv[2])
yaml.safe_dump(d, open(sys.argv[1], "w"), sort_keys=False, width=100000)
PY
}
# new_job FILE 'body of the job': append a job to a file (each file used here ends in its jobs)
new_job() { printf '\n  extra:\n    runs-on: ubuntu-24.04\n%b\n' "$2" >> "$1"; }
sidecar() { printf 'on: push\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: %s\n' "$TOK" > probe.yml; }
composite() { mkdir -p ../actions/x; printf 'runs:\n  using: composite\n  steps:\n    - uses: ./.github/workflows/ci.yml\n' > ../actions/x/action.yml; }
STEP='    steps:\n      - run: echo hi\n'
TOK='actions/create-github-app-token@bcd2ba49218906704ab6c1aa796996da409d3eb1'
export SX='${{ secrets.X }}'
ENVSEC='        env:\n          K: ${{ secrets.%s }}'
sec() { printf "$STEP$ENVSEC" "$1"; }          # a step with one secret in its env

case_ real ok nothing
# R1: a new consumer, the same in other spellings, a sidecar file, the other secret forms, merge keeping agent
case_ r1-agent-job          bad new_job promote.yml "    environment: agent\n$STEP"
case_ r1-agent-upper        bad new_job promote.yml "    environment: AGENT\n$STEP"
case_ r1-agent-expression   bad new_job promote.yml "    environment:\n      name: \${{ 'agent' }}\n$STEP"
case_ r1-auditor-secret     bad new_job release.yml "$(sec AUDITOR_APP_ID)"
case_ r1-token-action       bad new_job ci.yml "    steps:\n      - uses: $TOK"
case_ r1-sidecar-file       bad sidecar
case_ r1-tojson-spaced      bad new_job promote.yml "$STEP        env:\n          S: \${{ toJSON  (  secrets  ) }}"
case_ r1-secrets-index      bad new_job promote.yml "$STEP        env:\n          K: \${{ SECRETS['X'] }}"
case_ r1-inherit            bad new_job promote.yml '    uses: ./.github/workflows/scorecard.yml\n    secrets: inherit'
case_ r1-merge-agent        bad yaml_edit release.yml "d['jobs']['merge']['environment'] = 'agent'"
# R2: the release-merge environment and secrets in a second job
case_ r2-second-env         bad new_job promote.yml "    environment: release-merge\n$STEP"
case_ r2-env-mapped-upper   bad new_job promote.yml "    environment:\n      name: Release-Merge\n$STEP"
case_ r2-second-secret      bad new_job ci.yml "$(sec release_merge_app_private_key)"
# R3: a workflow-level block carrying a secret
case_ r3-workflow-env       bad yaml_edit promote.yml "d['env'] = {'K': os.environ['SX']}"
case_ r3-defaults           bad yaml_edit ci.yml "d['defaults'] = {'run': {'shell': os.environ['SX']}}"
# R4: a build step added to a credential job, in several spellings
case_ r4-go-build-release   bad yaml_edit release.yml \
  "d['jobs']['sign-and-publish']['steps'].append({'run': 'go build ./...'})"
case_ r4-make-env-job       bad yaml_edit promote.yml "d['jobs']['promote']['steps'].append({'run': 'make all'})"
case_ r4-docker-id-token    bad yaml_edit release.yml \
  "d['jobs']['sign-and-publish']['steps'].append({'run': 'docker  buildx build .'})"
case_ r4-govulncheck        bad yaml_edit wolfi-refresh.yml "d['jobs']['refresh']['steps'].append({'run': 'bash bin/install-scanner.sh govulncheck'})"
case_ r4-govulncheck-quoted bad yaml_edit release.yml \
  "d['jobs']['sign-and-publish']['steps'].append({'run': 'bash bin/install-scanner.sh govul\"nc\"heck'})"
case_ r4-installer-variable bad yaml_edit release.yml \
  "d['jobs']['sign-and-publish']['steps'].append({'run': 'bash bin/install-scanner.sh \$T'})"
case_ r4-secret-job-builds  bad new_job ci.yml "    steps:\n      - run: melange build x.yaml\n        env:\n          K: \${{ secrets.X }}"
# R5: ci.yml made callable, or called
case_ r5-workflow-call      bad yaml_edit ci.yml "d['on']['workflow_call'] = {}"
case_ r5-on-list            bad yaml_edit ci.yml "d['on'] = ['push', 'WORKFLOW_CALL']"
case_ r5-called-local       bad new_job promote.yml "    uses: ./.github/workflows/ci.yml"
case_ r5-called-remote      bad new_job promote.yml "    uses: fosterstack/cache/.github/workflows/CI.yml@main"
case_ r5-composite-action   bad composite
# R6: a second packages holder, a registry secret elsewhere, a second sign job
case_ r6-second-packages    bad yaml_edit ci.yml "d['jobs']['ci']['permissions'] = {'packages': 'write'}"
case_ r6-write-all          bad new_job promote.yml "    permissions: write-all\n$STEP"
case_ r6-dockerhub-token    bad new_job promote.yml "$(sec DOCKERHUB_TOKEN)"
# promote.yml's job personas (persona-uat environment, read-only token) holds none of the table's credentials
case_ r1-personas-agent     bad yaml_edit promote.yml "d['jobs']['personas']['environment'] = 'agent'"
case_ r1-personas-app       bad yaml_edit promote.yml \
  "d['jobs']['personas']['steps'].append({'run': 'true', 'env': {'K': '\${{ secrets.AUDITOR_APP_ID }}'}})"
case_ r6-personas-write     bad yaml_edit promote.yml "d['jobs']['personas']['permissions']['packages'] = 'write'"
case_ r6-personas-dockerhub bad yaml_edit promote.yml \
  "d['jobs']['personas']['steps'].append({'run': 'true', 'env': {'K': '\${{ secrets.DOCKERHUB_TOKEN }}'}})"
case_ r6-sign-elsewhere     bad new_job promote.yml "    environment: sign\n$STEP"
case_ r6-sign-expression    bad new_job promote.yml "    environment: \${{ 'sign' }}\n$STEP"

echo "agent-credential-wiring: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
