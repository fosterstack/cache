#!/usr/bin/env bash
# proves: REQ-PROMOTE-001-AC1, REQ-PROMOTE-001-AC2, REQ-PROMOTE-001-AC3, REQ-PROMOTE-001-AC4, REQ-PROMOTE-001-AC5, REQ-PROMOTE-001-AC6, REQ-PROMOTE-001-AC7
# promote.yml (promotion of the develop candidate to a release branch): the real workflow must pass the judge; each mutated copy
# (made through the parsed document, or on the text where the AC is about a comment) must be rejected for the reason named
# by its tag ("AC4 merge" and so on), so a crash or an unrelated failure is not a catch. Plain string checks read `run:` text
# only where an AC names a command (skopeo, bin/check-acceptance.sh, bin/persona-uat.py, the tag shape).
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
real="$root/.github/workflows/promote.yml"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0

judge() { python3 - "$1" "$2" "$root" <<'PY'
import re, sys, yaml
path, raw, root = sys.argv[1], sys.argv[2] == "raw", sys.argv[3]
L = lambda p: yaml.load(open(p), Loader=yaml.BaseLoader)
try:
    d = L(path)
except FileNotFoundError:
    print("promote.yml is missing"); sys.exit(1)
bad = []
def B(tag, msg=""): bad.append((tag + ": " + msg).rstrip(": "))
def strs(o):
    if isinstance(o, dict):
        for k, v in o.items(): yield from strs(k); yield from strs(v)
    elif isinstance(o, list):
        for x in o: yield from strs(x)
    else: yield str(o)
def vals(o):
    if isinstance(o, dict):
        for v in o.values(): yield from vals(v)
    elif isinstance(o, list):
        for x in o: yield from vals(x)
    else: yield str(o)
text = lambda o: "\n".join(strs(o))
steps = lambda j: [s for s in (j.get("steps") or []) if isinstance(s, dict)]
run = lambda j: "\n".join(str(s.get("run", "")) for s in steps(j))
def needs(j):
    n = j.get("needs") or []
    return [n] if isinstance(n, str) else list(n)
jobs = d.get("jobs") or {}
J = lambda n: jobs.get(n) or {}
for n in ("plan", "acceptance", "cut", "cleanup", "personas"):
    if n not in jobs: B("jobs", "no job " + n)

# AC1: triggers, the plan guard, the personas gate
on = d.get("on") or {}
if not isinstance(on, dict) or sorted(on) != ["workflow_dispatch", "workflow_run"]:
    B("AC1 triggers", "not exactly workflow_dispatch and workflow_run: %s" % (sorted(on) if isinstance(on, dict) else on))
inp = (on.get("workflow_dispatch") or {}).get("inputs") or {} if isinstance(on, dict) else {}
b = inp.get("bump") or {}
if sorted(inp) != ["bump"] or b.get("type") != "choice" or b.get("required") != "true" or sorted(b.get("options") or []) != ["major", "minor"]:
    B("AC1 bump input", "need one required choice input bump with options minor and major: %s" % inp)
wr = on.get("workflow_run") or {} if isinstance(on, dict) else {}
if wr.get("workflows") != ["CI"] or wr.get("types") != ["completed"] or wr.get("branches") != ["release/**"]:
    B("AC1 workflow_run", "need CI, completed, release/**: %s" % wr)
if list(jobs)[:1] != ["plan"]:
    B("AC1 first job", "the first job is not plan")
P = J("plan")
if "refs/heads/develop" not in run(P) or "exit 1" not in run(P):
    B("AC1 plan ref guard", "plan has no step that fails a dispatch off develop")
E = J("personas")
pif = str(E.get("if", ""))
if "workflow_run.conclusion" not in pif or "'success'" not in pif:
    B("AC1 personas gate", "personas does not require the workflow_run conclusion success")
if "workflow_run.head_branch" not in pif or "release/" not in pif:
    B("AC1 personas gate", "personas does not require a release/ head branch")

# AC2: the plan job
pr, pt = run(P), text(P)
if "VERSION" not in pr: B("AC2 version", "plan does not read VERSION")
if not ("git tag" in pr or "ls-remote --tags" in pr) or "-g" not in pr or "exit 1" not in pr:
    B("AC2 tag lookup", "plan does not look for the -g tag on the commit and fail without one")
if "ghcr.io/fosterstack/cache-candidates:" not in pt: B("AC2 candidate name", "not ghcr.io/fosterstack/cache-candidates:")
if "skopeo inspect" not in pr: B("AC2 skopeo", "plan does not skopeo inspect the candidate")
if "github.sha" not in pt and "origin/develop" not in pt: B("AC2 commit", "plan does not take the develop head")
if len(P.get("outputs") or {}) < 4 or "release/v" not in pt: B("AC2 outputs", "need commit, version, release/vX.Y and digest outputs")

# AC3: the acceptance matrix
A = J("acceptance")
at, ar = text(A), run(A)
SUITES, CHIPS = {"gradle", "maven", "egress", "k8s"}, {"ubuntu-24.04", "ubuntu-24.04-arm"}
if set(vals((A.get("strategy") or {}).get("matrix") or {})) != SUITES | CHIPS or "matrix." not in str(A.get("runs-on")):
    B("AC3 matrix", "need the four suites on both chips, runs-on from the matrix")
if "plan" not in needs(A): B("AC3 needs", "acceptance does not need plan")
if not any("actions/checkout@" in str(s.get("uses")) and "needs.plan.outputs" in str((s.get("with") or {}).get("ref")) for s in steps(A)):
    B("AC3 checkout ref", "no checkout of the promoted commit")
if not all(x in ar for x in ("skopeo copy", "--all", "oci:")) or "needs.plan.outputs" not in at:
    B("AC3 skopeo copy", "need skopeo copy --all of the plan's candidate into an oci: layout")
if "image-production" not in at: B("AC3 digests file", "no digests file naming image-production")
if "bin/check-acceptance.sh" not in ar: B("AC3 check-acceptance", "bin/check-acceptance.sh is not run")
if A.get("permissions") != {"packages": "read"}: B("AC3 permissions", "not packages read only: %s" % A.get("permissions"))
for t in ("go test", "pytest", "npm test", "persona-uat.py", "make test", "bats "):
    if t in ar: B("AC3 other test", "acceptance runs " + t)

# AC4: the cut job
C = J("cut")
ct, cr = text(C), run(C)
if "acceptance" not in needs(C): B("AC4 needs acceptance", "cut does not need acceptance")
if "plan" not in needs(C): B("AC4 needs plan", "cut does not need plan")
if "workflow_dispatch" not in str(C.get("if", "")): B("AC4 dispatch only", "cut has no workflow_dispatch condition")
if "release/" not in cr or "needs.plan.outputs" not in ct: B("AC4 promoted commit", "no release/ branch at the plan's commit")
if "git/refs" not in cr and "exit 1" not in cr: B("AC4 branch exists", "nothing fails when the branch exists")
if "feature/" not in cr: B("AC4 pr branch", "the pull request is not from a feature/ branch")
if "develop" not in cr or not any(x in cr for x in ("gh pr create", "pulls", "createPullRequest")): B("AC4 pr base", "no pull request into develop")
if not any(x in cr for x in ("createCommitOnBranch", "contents/VERSION", "git/commits")) or "git commit" in cr:
    B("AC4 signed commit", "the VERSION commit is not made through the GitHub API (or a local git commit is made)")
if "inputs.bump" not in ct or "minor" not in ct or "major" not in ct: B("AC4 bump", "the VERSION bump does not follow inputs.bump minor or major")
for t in ("pr merge", "--auto", "enablePullRequestAutoMerge", "auto_merge", "git merge", "/merge"):
    if t in cr: B("AC4 merge", "cut merges or arms auto-merge: " + t)

# AC5: the tag cleanup job
K = J("cleanup")
kt, kr = text(K), run(K)
if "cut" not in needs(K): B("AC5 needs cut", "cleanup does not need cut")
if K.get("permissions") != {"contents": "write", "packages": "write"}: B("AC5 permissions", "not contents write and packages write only: %s" % K.get("permissions"))
if "-g" not in kr: B("AC5 tag shape", "no tag of the vX.Y.Z-g<hex> shape is named")
if "is-ancestor" not in kr and "--merged" not in kr: B("AC5 ancestor", "no ancestor test of the promoted commit")
if "needs." not in kt: B("AC5 promoted commit", "the promoted commit is not read from the plan")
if not any(x in kr for x in ("--delete", "tag -d", ":refs/tags", "refs/tags")): B("AC5 tag deletion", "no tag is deleted")
if "cache-candidates" not in kt or "versions" not in kr or "DELETE" not in kr.upper(): B("AC5 package version", "the cache-candidates package version is not deleted")
for ln in kr.splitlines():
    if any(x in ln for x in ("--delete", "tag -d", ":refs/tags", "-X DELETE")) and re.search(r"\bv\d+\.\d+", ln) and "-g" not in ln:
        B("AC5 release tag", "a release-shaped tag is deleted: " + ln.strip())

# AC6: the personas job
perm = E.get("permissions") or {}
env = E.get("environment"); env = env.get("name") if isinstance(env, dict) else env
if "vars.PERSONA_UAT_ENABLED == 'true'" not in pif: B("AC6 gate", "no PERSONA_UAT_ENABLED == 'true' gate")
if env != "persona-uat": B("AC6 environment", "environment is %s" % env)
if E.get("runs-on") != "ubuntu-24.04": B("AC6 runner", "runs-on is %s" % E.get("runs-on"))
if "cleanup" not in needs(E) or "needs.cleanup.result" not in pif: B("AC6 needs cleanup", "personas does not wait for a passed cleanup")
if perm.get("id-token") != "write": B("AC6 id-token", "personas lacks id-token write")
reg = (E.get("services") or {}).get("registry") or {}
if not str(reg.get("image", "")).startswith("registry:2@sha256:"): B("AC6 registry service", "no registry:2 service pinned by digest")
if not reg.get("ports") or any(not str(p).startswith("127.0.0.1:") for p in reg["ports"]): B("AC6 loopback", "registry ports are not on 127.0.0.1")
er, et = run(E), text(E)
if "skopeo copy" not in er or "needs.plan.outputs" not in et or "localhost:5000" not in et: B("AC6 skopeo copy", "no skopeo copy of the plan's candidate into the local registry")
if "digest" not in er.lower() or "exit 1" not in er: B("AC6 digest check", "the held digest is not checked against the plan's")
if "workflow_run.head_sha" not in et: B("AC6 workflow_run commit", "no use of the workflow_run head commit")
if "crane" in et.lower(): B("AC6 crane", "personas uses crane")
if any("upload-artifact" in str(s.get("uses")) and ".cms" not in str((s.get("with") or {}).get("path")) for s in steps(E)):
    B("AC6 uploads", "an upload other than the encrypted reports")
ref = L(root + "/.github/workflows/persona-uat.yml")["jobs"]["persona-uat-rc"]
rcs = next(s for s in steps(ref) if "--mode rc" in str(s.get("run")))
ps = [s for s in steps(E) if "persona-uat.py" in str(s.get("run")) and "--mode rc" in str(s.get("run"))]
norm = lambda s: " ".join(str(s).split())
if len(ps) != 1 or norm(ps[0]["run"]) != norm(rcs["run"]) or sorted(ps[0].get("env") or {}) != sorted(rcs["env"]) \
        or any((ps[0].get("env") or {}).get(k) != v for k, v in rcs["env"].items() if k != "PERSONA_UAT_IMAGE") \
        or "localhost:5000/" not in str((ps[0].get("env") or {}).get("PERSONA_UAT_IMAGE")):
    B("AC6 persona run", "bin/persona-uat.py is not run in rc mode with the rc leg's env and command")
if any(t in text(ref) and t not in et for t in ("getIDToken", "mint-identity", "remove-identity", "anthropic-identity-token")):
    B("AC6 identity token", "the federated identity token is not handled as in the rc leg")

# AC7: pins, permissions, no build, no install, no performance test, one concurrency group
for jn, j in jobs.items():
    refs = [str(s.get("uses")) for s in steps(j) if s.get("uses")] + ([str(j["uses"])] if j.get("uses") else [])
    for u in refs:
        if not re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u): B("AC7 pin", "%s: action not pinned to a 40-hex commit: %s" % (jn, u))
        if "setup-" in u or "install" in u: B("AC7 install", "%s: %s installs a tool" % (jn, u))
    imgs = [str(v.get("image")) for v in (j.get("services") or {}).values()] + [str((j.get("container") or {}).get("image", "x@sha256:" + "0" * 64))]
    for im in imgs:
        if not re.search(r"@sha256:[0-9a-f]{64}$", im): B("AC7 service image", "%s: image not by digest: %s" % (jn, im))
    r = run(j).lower()
    # a command of the runner: the word starts a line or follows && ; | $( (not inside quotes, a printf or a container's own shell)
    for ln in r.splitlines():
        for t in ("curl", "wget", "apt-get", "apt install", "npm install", "go install", "brew install", "extension install"):
            if re.search(r"(^|&&|;|\||\$\()\s*(sudo\s+)?(gh\s+)?" + t + r"(\s|$)", ln.strip()):
                B("AC7 install", "%s downloads or installs: %s" % (jn, t))
    # the persona driver's hash-pinned Python dependencies are the one install allowed (owner's ruling), in the two forms of the persona-uat.yml rc leg
    for ln in run(j).splitlines():
        if "pip install" in ln or "pip3 install" in ln:
            w = ln.split()
            if not (ln.strip().startswith("python3 -m pip install ") and "--require-hashes" in w and "--only-binary=:all:" in w
                    and w[-2:] in (["-r", ".github/agent/pip-requirements.txt"], ["-r", "bin/persona-uat-requirements.txt"])):
                B("AC7 install", "%s: a pip install that is not the hash-pinned persona requirements: %s" % (jn, ln.strip()))
    for t in ("docker build", "docker buildx", "go build", "apko", "melange", "bin/build.sh"):
        if t in r: B("AC7 build", "%s builds: %s" % (jn, t))
    names = " ".join(str(s.get("name", "")).lower() for s in steps(j)) + " " + r
    for t in ("performance", "benchmark", "perf test", "perf-test", "perftest", "load test", "loadtest"):
        if t in names: B("AC7 performance", "%s names a performance test: %s" % (jn, t))
    if "permissions" not in j: B("AC7 job permissions", jn + " states no permissions")
    elif jn != "personas" and "id-token" in (j.get("permissions") or {}): B("AC7 id-token", jn + " holds id-token")
if d.get("permissions") != {"contents": "read"}: B("AC7 workflow permissions", "not contents read only: %s" % d.get("permissions"))
cc = d.get("concurrency")
if not isinstance(cc, dict) or not cc.get("group") or "${{" in cc["group"] or cc.get("cancel-in-progress") != "false" \
        or any("concurrency" in j for j in jobs.values()):
    B("AC7 concurrency", "need one constant top-level group, cancel-in-progress false, none per job: %s" % cc)
if raw:
    for ln in open(path).read().splitlines():
        if re.search(r"\buses:", ln) and not re.search(r"uses:\s*\S+@[0-9a-f]{40}\s+#\s*\S+", ln): B("AC7 comment", "no version comment: " + ln.strip())
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}

# case_ <yaml|text> <name> <want: ok or a tag> ; the edit comes on stdin, python over d (yaml) or s (text)
case_() {
  local kind=$1 name=$2 want=$3 edit f="$work/$2.yml" out got raw=raw
  edit=$(cat)
  if [ -z "$edit" ]; then cp "$real" "$f" 2>/dev/null || cp /dev/null "$f.none"
  elif [ ! -f "$real" ]; then failn=$((failn+1)); echo "FAIL $name: no promote.yml to mutate"; return
  else
    cp "$real" "$f"
    python3 - "$f" "$kind" "$edit" <<'PY'
import re, sys, yaml
p, kind, edit = sys.argv[1:4]
def suball(o, old, new):
    if isinstance(o, dict):
        for k in o: o[k] = suball(o[k], old, new)
    elif isinstance(o, list):
        for i, x in enumerate(o): o[i] = suball(x, old, new)
    elif isinstance(o, str): return o.replace(old, new)
    return o
def dropval(o, v):
    if isinstance(o, dict):
        for x in o.values(): dropval(x, v)
    elif isinstance(o, list):
        o[:] = [x for x in o if x != v]
        for x in o: dropval(x, v)
stp = lambda j, t: next(x for x in j["steps"] if t in str(x))
if kind == "text":
    s = open(p).read(); exec(edit); open(p, "w").write(s)
else:
    raw = False
    d = yaml.load(open(p), Loader=yaml.BaseLoader)
    PL, A, CU, CL, PE = (d["jobs"][n] for n in ("plan", "acceptance", "cut", "cleanup", "personas"))
    exec(edit)
    yaml.safe_dump(d, open(p, "w"), sort_keys=False, width=100000)
PY
    [ "$kind" = yaml ] && raw=yaml
  fi
  if out=$(judge "$f" "$raw"); then got=ok; else got=bad; fi
  if { [ "$want" = ok ] && [ "$got" = ok ]; } || { [ "$want" != ok ] && [ "$got" = bad ] && [[ "$out" == *"$want"* ]]; }
  then pass=$((pass+1)); echo "PASS $name -> $got (${out:0:150})"
  else failn=$((failn+1)); echo "FAIL $name -> $got, want $want (${out:0:300})"; fi
}
# a mutation with the same shape: m <name> <tag> <python over d>
m() { case_ yaml "$1" "$2" <<<"$3"; }

case_ yaml real ok </dev/null
# AC1
m schedule-trigger        "AC1 triggers"          'd["on"]["schedule"] = [{"cron": "0 5 * * *"}]'
m push-trigger            "AC1 triggers"          'd["on"]["push"] = {}'
m pull_request-trigger    "AC1 triggers"          'd["on"]["pull_request"] = {}'
m bump-option-patch       "AC1 bump input"        'd["on"]["workflow_dispatch"]["inputs"]["bump"]["options"].append("patch")'
m bump-option-major-gone  "AC1 bump input"        'd["on"]["workflow_dispatch"]["inputs"]["bump"]["options"].remove("major")'
m bump-not-required       "AC1 bump input"        'd["on"]["workflow_dispatch"]["inputs"]["bump"]["required"] = "false"'
m bump-extra-input        "AC1 bump input"        'd["on"]["workflow_dispatch"]["inputs"]["other"] = {"type": "string"}'
m workflow-run-any-branch "AC1 workflow_run"      'd["on"]["workflow_run"]["branches"] = ["**"]'
m workflow-run-other-wf   "AC1 workflow_run"      'd["on"]["workflow_run"]["workflows"] = ["Build"]'
m plan-guard-wrong-ref    "AC1 plan ref guard"    'suball(PL, "refs/heads/develop", "refs/heads/main")'
m plan-not-first          "AC1 first job"         'd["jobs"] = {**{k: v for k, v in d["jobs"].items() if k != "plan"}, "plan": PL}'
m personas-no-conclusion  "AC1 personas gate"     'PE["if"] = PE["if"].replace("workflow_run.conclusion", "workflow_run.status")'
m personas-no-head-branch "AC1 personas gate"     'PE["if"] = PE["if"].replace("workflow_run.head_branch", "workflow_run.head_sha")'
# AC2
m plan-no-skopeo-inspect  "AC2 skopeo"            'suball(PL, "skopeo inspect", "true")'
m plan-other-repo         "AC2 candidate name"    'suball(PL, "cache-candidates", "cache")'
m plan-no-tag-lookup      "AC2 tag lookup"        'suball(PL, "git tag", "git log"); suball(PL, "ls-remote --tags", "ls-remote")'
m plan-no-version         "AC2 version"           'suball(PL, "VERSION", "VER")'
m plan-outputs-short      "AC2 outputs"           'o = PL["outputs"]; [o.pop(k) for k in list(o)[3:]]'
# AC3
m acc-no-k8s              "AC3 matrix"            'dropval(A["strategy"]["matrix"], "k8s")'
m acc-no-arm              "AC3 matrix"            'dropval(A["strategy"]["matrix"], "ubuntu-24.04-arm")'
m acc-extra-suite         "AC3 matrix"            'A["strategy"]["matrix"]["extra"] = ["unit"]'
m acc-copy-one-arch       "AC3 skopeo copy"       'suball(A, "--all", "")'
m acc-checkout-develop    "AC3 checkout ref"      'stp(A, "actions/checkout@")["with"]["ref"] = "develop"'
m acc-no-digests-name     "AC3 digests file"      'suball(A, "image-production", "image")'
m acc-no-check-script     "AC3 check-acceptance"  'suball(A, "bin/check-acceptance.sh", "true")'
m acc-contents-write      "AC3 permissions"       'A["permissions"]["contents"] = "write"'
m acc-other-test          "AC3 other test"        'A["steps"].append({"name": "unit", "run": "go test ./..."})'
m acc-docker-build        "AC7 build"             'A["steps"].append({"name": "b", "run": "docker build -t x ."})'
m acc-pip-install         "AC7 install"           'A["steps"].append({"name": "i", "run": "pip install foo"})'
m pip-no-require-hashes   "AC7 install"           'PE["steps"].append({"name": "i", "run": "python3 -m pip install --quiet --only-binary=:all: -r bin/persona-uat-requirements.txt"})'
m pip-other-requirements  "AC7 install"           'PE["steps"].append({"name": "i", "run": "python3 -m pip install --require-hashes --only-binary=:all: -r other.txt"})'
# AC4
m cut-not-after-acceptance "AC4 needs acceptance" 'CU["needs"] = ["plan"]'
m cut-runs-on-workflow-run "AC4 dispatch only"    'CU.pop("if", None)'
m cut-at-develop-head     "AC4 promoted commit"   'suball(CU, "needs.plan.outputs", "github.sha")'
m cut-branch-exists-ok    "AC4 branch exists"     'suball(CU, "exit 1", "true"); suball(CU, "git/refs", "git/x")'
m cut-pr-not-feature      "AC4 pr branch"         'suball(CU, "feature/", "bump/")'
m cut-pr-into-main        "AC4 pr base"           'suball(CU, "develop", "main")'
m cut-local-commit        "AC4 signed commit"     '[suball(CU, x, "x") for x in ("createCommitOnBranch", "contents/VERSION", "git/commits")]; CU["steps"].append({"name": "c", "run": "git commit -m bump && git push"})'
m cut-ignores-bump        "AC4 bump"              'suball(CU, "inputs.bump", "inputs.x")'
m cut-auto-merge          "AC4 merge"             'CU["steps"].append({"name": "m", "run": "gh pr merge --auto --merge"})'
# AC5
m cleanup-not-after-cut   "AC5 needs cut"         'CL["needs"] = ["plan"]'
m cleanup-extra-perm      "AC5 permissions"       'CL["permissions"]["pull-requests"] = "write"'
m cleanup-no-packages     "AC5 permissions"       'CL["permissions"].pop("packages")'
m cleanup-all-v-tags      "AC5 tag shape"         'suball(CL, "-g", "")'
m cleanup-release-tag     "AC5 release tag"       'CL["steps"].append({"name": "r", "run": "git push origin --delete v0.3.0"})'
m cleanup-no-ancestor     "AC5 ancestor"          'suball(CL, "is-ancestor", "cat-file -e"); suball(CL, "--merged", "--list")'
m cleanup-no-promoted     "AC5 promoted commit"   'suball(CL, "needs.", "x.")'
m cleanup-keeps-package   "AC5 package version"   'suball(CL, "versions", "x")'
# AC6
m personas-gate-removed   "AC6 gate"              'PE["if"] = PE["if"].replace("vars.PERSONA_UAT_ENABLED == '"'"'true'"'"'", "true")'
m personas-gate-loosened  "AC6 gate"              'PE["if"] = PE["if"].replace("== '"'"'true'"'"'", "!= '"''"'")'
m personas-other-env      "AC6 environment"       'PE["environment"] = "release"'
m personas-latest-runner  "AC6 runner"            'PE["runs-on"] = "ubuntu-latest"'
m personas-no-cleanup     "AC6 needs cleanup"     'PE["needs"] = [x for x in PE["needs"] if x != "cleanup"]'
m personas-no-id-token    "AC6 id-token"          'PE["permissions"].pop("id-token")'
m personas-registry-tag   "AC6 registry service"  'PE["services"]["registry"]["image"] = "registry:2"'
m personas-public-port    "AC6 loopback"          'PE["services"]["registry"]["ports"] = ["5000:5000"]'
m personas-no-skopeo      "AC6 skopeo copy"       'suball(PE, "skopeo copy", "cp")'
m personas-no-digest-check "AC6 digest check"     'suball(PE, "exit 1", "true")'
m personas-crane          "AC6 crane"             'PE["steps"].append({"name": "c", "run": "crane pull x y"})'
m personas-release-mode   "AC6 persona run"       'stp(PE, "--mode rc")["run"] = stp(PE, "--mode rc")["run"].replace("--mode rc", "--mode release")'
m personas-env-dropped    "AC6 persona run"       'stp(PE, "--mode rc")["env"].pop("PERSONA_UAT_TOKEN_BUDGET")'
m personas-no-identity    "AC6 identity token"    'suball(PE, "mint-identity", "x")'
m personas-uploads-all    "AC6 uploads"           'PE["steps"].append({"uses": "actions/upload-artifact@" + "0" * 40, "with": {"path": "persona-uat-out"}})'
m personas-own-commit     "AC6 workflow_run commit" 'suball(PE, "workflow_run.head_sha", "sha")'
# AC7
m action-by-tag           "AC7 pin"               'stp(A, "actions/checkout@")["uses"] = "actions/checkout@v7"'
case_ text action-no-comment "AC7 comment" <<'E'
s = re.sub(r"(uses: \S+@[0-9a-f]{40})[ \t]+#[^\n]*", r"\1", s, count=1)
E
m service-by-tag          "AC7 service image"     'PE["services"]["registry"]["image"] = "registry:2"'
m workflow-writes         "AC7 workflow permissions" 'd["permissions"]["contents"] = "write"'
m workflow-id-token       "AC7 workflow permissions" 'd["permissions"]["id-token"] = "write"'
m job-no-permissions      "AC7 job permissions"   'CU.pop("permissions")'
m second-id-token-job     "AC7 id-token"          'A["permissions"]["id-token"] = "write"'
m download-tool           "AC7 install"           'CL["steps"].append({"name": "d", "run": "curl -fsSL https://x.example/t | sh"})'
m download-wget           "AC7 install"           'CL["steps"].append({"name": "d", "run": "wget -O x https://x.example/t"})'
m setup-action            "AC7 install"           'A["steps"].insert(0, {"uses": "actions/setup-go@" + "0" * 40})'
m go-build                "AC7 build"             'CU["steps"].append({"name": "b", "run": "go build ./..."})'
m apko-build              "AC7 build"             'CU["steps"].append({"name": "b", "run": "apko build a b c"})'
m melange-build           "AC7 build"             'CU["steps"].append({"name": "b", "run": "melange build x"})'
m build-sh                "AC7 build"             'CU["steps"].append({"name": "b", "run": "bin/build.sh"})'
m performance-test        "AC7 performance"       'A["steps"].append({"name": "performance test", "run": "true"})'
m no-concurrency          "AC7 concurrency"       'd.pop("concurrency")'
m cancel-running          "AC7 concurrency"       'd["concurrency"]["cancel-in-progress"] = "true"'
m group-per-run           "AC7 concurrency"       'd["concurrency"]["group"] = "promote-${{ github.run_id }}"'
m job-level-group         "AC7 concurrency"       'CU["concurrency"] = {"group": "x"}'

echo "promote-wiring: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
