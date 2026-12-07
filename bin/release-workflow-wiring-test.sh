#!/usr/bin/env bash
# proves: REQ-REL-017-AC18, REQ-REL-018-AC1, REQ-REL-018-AC2, REQ-REL-018-AC3, REQ-REL-018-AC10, REQ-REL-018-AC11, REQ-REL-018-AC12, REQ-REL-018-AC13, REQ-CHAIN-001-AC9, REQ-CHAIN-003-AC5, REQ-CHAIN-004-AC1, REQ-CHAIN-004-AC12, REQ-CHAIN-004-AC14, REQ-CHAIN-004-AC19, REQ-CHAIN-005-AC1, REQ-CHAIN-005-AC7, REQ-CHAIN-006-AC1, REQ-REL-017-AC1, REQ-REL-017-AC2, REQ-REL-017-AC10, REQ-REL-017-AC11, REQ-REL-017-AC12, REQ-REL-017-AC15, REQ-REL-017-AC16, REQ-REL-017-AC17
# The release is ONE workflow file, .github/workflows/release.yml (owner rule workflow-grouped-by-purpose, Nov 13 2026), and since v0.4 it runs only on the owner's signed
# tag (REQ-REL-017). This suite judges that file from the PARSED workflow (never from substrings of the text), once on the real file, which must pass, and on mutated
# copies, each of which must be refused FOR THE REASON NAMED (a refusal for another reason, or a crash, counts as a failure). What it pins is what the English rows say and nothing more:
#   REQ-REL-017-AC1   the triggers (as amended for the hotfix start): a push of a v*.*.* tag, workflow_call, and the one workflow_dispatch of REQ-REL-018; no branch or schedule; no job that signs, publishes, merges or holds a write or an identity token runs in snapshot mode
#   REQ-REL-018-AC1  the one dispatch input, the guards of hotfix-check, sign-tag and cut (event, main, this file), the concurrency group that does not cancel
#   REQ-REL-018-AC2  hotfix-check: needs nothing, contents/checks/packages read, no environment/id-token/secret, whole-history checkout, --hotfix with the branch name through env, uploads tag-request
#   REQ-REL-018-AC3  sign-tag (environment sign, KMS literals, the three tag-sign scripts, the only tag signer) and cut (environment agent, App token, checks the request and release_tag_signer, then pushes)
#   REQ-REL-018-AC10 verify on a tag push only, with a job output hotfix set from ./hotfix when it exists; merge needs verify and release, takes env HOTFIX from that output, and runs bin/release-merge-hotfix.sh when [ -n "$HOTFIX" ] and bin/release-merge.sh otherwise, never reading branch tips
#   REQ-REL-018-AC11 release-failed: the hotfix issue says the hotfix is started again by running Release on main with the same branch, which replaces the unreleased tag and draft release (no "no retry", no "once the cause is fixed"); the tag-run issues carry one sentence of the same kind
#   REQ-REL-018-AC12 cut: whole-history checkout and a fetch of the commit of tag-request/commit before the tag push
#   REQ-REL-018-AC13 cut: deletes a stale remote tag (only when git ls-remote shows it) and a draft release of it (only when gh release list --json tagName,isDraft shows a draft), before the push, with the App token only
#   REQ-REL-017-AC2   the job graph: verify first (needs nothing; contents, checks and packages read; no id-token, environment or secret), every job of the tag path needs it, the exact job list
#   REQ-REL-017-AC10  compare, release-verify and release: their needs, compare's permissions and the call of bin/release-candidate-compare.sh, no Rebuild record or apk comparison in the release
#   REQ-REL-017-AC11  the seven removed jobs (sign-tag and cut are the hotfix start's now; sign-tag is the third holder of id-token, in the environment sign), rebuild-apk and rebuild-assemble in snapshot mode only, the jobs of the environment sign and the holders of id-token, .github/policy/id-token-jobs.json
#   REQ-REL-017-AC12  Check on a tag: one job on amd64 with the one scanners step (bin/check-govulncheck.py only), sign-check signing that one record, release-verify without the second chip
#   REQ-REL-017-AC15  merge: needs release and verify (REQ-REL-018-AC10), environment release-merge, the release-merge App's token for contents write on this repository, bin/release-merge.sh incoming then keep, no key, no identity token
#   REQ-REL-017-AC16  release-failed: needs every job of the tag path, contents read and issues write, one issue, no retry
#   REQ-REL-017-AC17  verify, compare and merge and the scripts they run install no tool, pin every action to a full hash with its version comment, sign nothing keylessly
#   REQ-CHAIN-001-AC9  the two sign jobs: environment sign, exactly contents read and id-token write, the three KMS federation literals as job env, the only jobs that run a signing command; no other file names the key role
#   REQ-CHAIN-004-AC1  Build: build-apk (matrix over both chips), build-assemble, their permissions, steps and shape
#   REQ-CHAIN-004-AC12 the one input `mode` on workflow_call, the guard step after the checkout, one Witness step per mode with its closed step name
#   REQ-CHAIN-004-AC19 the hostile Build step runs in every build: no condition, no token
#   REQ-CHAIN-005-AC1 / AC7  Rebuild (snapshot callers only): rebuild-apk is ONE job over both chips, rebuild-assemble, both starting from the unsigned artifact witness-build, the snapshot step names
#   REQ-CHAIN-004-AC14 the snapshot caller main-candidate-rescan.yml (v0.4 part 2: scan.yml, the other caller, is gone; its job build; the permissions ceiling is the called file's set; no job reachable in snapshot
#                      mode requests a write or an id-token) -- the callers' own shape is also judged by bin/workflow-consolidation-test.sh
#   REQ-CHAIN-003-AC5  who may call release.yml (only main-candidate-rescan.yml, in snapshot mode) and the guard of every sign job and of release
# Needs python3 with PyYAML (apt: python3-yaml). No network, no secrets.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0
python3 -c 'import yaml' 2> /dev/null || { echo "FAIL python3 needs PyYAML (install the python3-yaml package)"; exit 1; }
cat > "$work/judge.py" <<'PY'
import glob, json, os, re, sys, yaml

path, root = sys.argv[1], sys.argv[2]
WF = os.path.join(root, ".github/workflows")
RUNNERS = ["ubuntu-24.04", "ubuntu-24.04-arm"]
SIGN_JOBS = ["sign", "sign-check"]
BUILD_JOBS = ["build-apk", "build-assemble"]
REBUILD_JOBS = ["rebuild-apk", "rebuild-assemble"]           # snapshot mode only (REQ-REL-017-AC11)
CHECK_JOBS = ["check-govulncheck", "check"]
RELEASE_STEPS = [(x, "bin/%s.sh" % x) for x in ("release-verify", "release-apks", "release-publish", "release-sign", "release-postverify", "release-assets")]   # postverify before assets
# the jobs of a tag run, REQ-REL-017-AC2 (the Rebuild jobs are the two more that snapshot mode runs)
TAG_PATH = ["verify", "build-apk", "build-assemble", "sign", "hostile-verify", "hostile-verdict", "check-govulncheck", "check", "sign-check", "compare", "scan", "release-verify", "release",
            "merge", "live-test-release", "release-failed"]
HOTFIX_JOBS = ["hotfix-check", "sign-tag", "cut"]            # the hotfix start (REQ-REL-018): they run on workflow_dispatch only, never on a tag push (REQ-REL-017-AC2)
ALL_JOBS = TAG_PATH + REBUILD_JOBS + HOTFIX_JOBS
REMOVED = ["decide", "patch-notes", "patch-failed", "sign-rebuild", "release-compare", "persona-uat-rc", "persona-uat-compliance"]   # REQ-REL-017-AC11 (sign-tag and cut came back as the hotfix start's jobs, REQ-REL-018-AC3)
CHAIN = ["verify", "build-apk", "build-assemble", "sign", "rebuild-apk", "rebuild-assemble", "check-govulncheck", "check", "sign-check", "compare", "scan", "release-verify", "release"]
KMS_ENV = ["AWS_ROLE_ARN", "AWS_REGION", "RELEASE_KMS_KEY_REF"]
NEEDS = {   # exactly: the lists the spec states, and the unchanged ones of the chain
    "verify": [], "build-apk": [], "build-assemble": ["build-apk"], "sign": ["build-assemble", "compare", "scan", "verify"], "scan": ["build-assemble", "compare"], "rebuild-apk": ["build-assemble"], "rebuild-assemble": ["rebuild-apk"],
    "sign-check": ["build-assemble", "check", "sign"],
    "compare": ["verify", "build-assemble"], "release-verify": ["compare", "sign", "sign-check"],
    "release": ["verify", "compare", "release-verify", "hostile-verdict"], "merge": ["release", "verify"],
    "hotfix-check": [], "sign-tag": ["hotfix-check"], "cut": ["hotfix-check", "sign-tag"],      # REQ-REL-018-AC2, AC3
}
NEEDS_AT_LEAST = {"check": ["check-govulncheck", "build-assemble"]}
HEX40 = r"[0-9a-f]{40}"

def norm(expr):
    """an expression with the ${{ }} wrapper removed and whitespace removed only OUTSIDE quoted strings (exact comparison)"""
    e = str(expr).strip()
    m = re.fullmatch(r"\$\{\{(.*)\}\}", e, re.S)
    e = m.group(1) if m else e
    out, q = [], None
    for c in e:
        if q:
            out.append(c); q = None if c == q else q
        elif c in "'\"":
            out.append(c); q = c
        elif not c.isspace():
            out.append(c)
    return "".join(out)
S = norm("inputs.mode != 'snapshot' && github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v') && startsWith(github.workflow_ref, format('{0}/.github/workflows/release.yml@', github.repository))")
NOT_SNAPSHOT = norm("inputs.mode != 'snapshot'")
SNAPSHOT_ONLY = norm("inputs.mode == 'snapshot'")
# the three conditions every job of the hotfix start carries (REQ-REL-018-AC1): this event, the main branch, this repository's own release.yml (a called copy has the caller's workflow_ref)
HOTFIX_GUARD = [norm("github.event_name == 'workflow_dispatch'"), norm("github.ref == 'refs/heads/main'"),
                norm("startsWith(github.workflow_ref, format('{0}/.github/workflows/release.yml@', github.repository))")]
def hotfix_guarded(j): return all(g in norm(j.get("if", "")) for g in HOTFIX_GUARD)

def load(p): return yaml.load(open(p), Loader=yaml.BaseLoader)
def needs_of(j):
    n = j.get("needs") or []
    return [n] if isinstance(n, str) else list(n)
def steps_of(j): return [s for s in (j.get("steps") or []) if isinstance(s, dict)]
def runs_of(j): return "\n".join((s.get("run") or "") for s in steps_of(j))
def text_of(o): return json.dumps(o, sort_keys=True)
def matrix_runners(j):
    m = ((j.get("strategy") or {}).get("matrix") or {})
    vals = [v for k, v in m.items() if k not in ("include", "exclude")]
    return vals[0] if len(vals) == 1 and isinstance(vals[0], list) else None
def witness_lines(j):   # (step name, script) of every witnessed(-local).sh line of a job
    out = []
    for s in steps_of(j):
        for m in re.finditer(r"bash bin/witnessed(?:-local)?\.sh (\S+) (\S+)", s.get("run") or ""):
            out.append((m.group(1), m.group(2), s))
    return out
def downloads(j): return [((s.get("with") or {}).get("name"), str((s.get("with") or {}).get("path", "")).rstrip("/")) for s in steps_of(j) if "actions/download-artifact@" in str(s.get("uses"))]
def uploads(j): return [((s.get("with") or {}).get("name"), str((s.get("with") or {}).get("path", "")).rstrip("/")) for s in steps_of(j) if "actions/upload-artifact@" in str(s.get("uses"))]

bad = []
d = DOC if "DOC" in globals() else load(path)      # the batch runner hands over a parsed (mutated) copy
jobs = d.get("jobs") or {}
on = d.get("on") or {}
if not isinstance(on, dict):
    bad.append("on: is not a mapping"); on = {}

# ---- the triggers and the workflow level (REQ-REL-017-AC1, REQ-CHAIN-004-AC12) ----------------------------------------------------------------------------
for k in on:
    if k not in ("push", "workflow_call", "workflow_dispatch"):
        bad.append("release.yml has the trigger %s: the push of a v*.*.* tag starts a release, the one workflow_dispatch starts a hotfix (REQ-REL-018), workflow_call stays for the snapshot callers" % k)
push = on.get("push")
if not isinstance(push, dict) or sorted(push) != ["tags"] or push["tags"] != ["v*.*.*"]:
    bad.append("the push trigger is not exactly tags: [v*.*.*] (the owner's release tags alone, and no exclusion: a candidate tag has no v; no branches, no paths, no other pattern): %s" % push)
wd = on.get("workflow_dispatch")
if wd is None:
    bad.append("release.yml has no workflow_dispatch trigger: the hotfix start (REQ-REL-018-AC1) is one")
else:
    wdi = (wd or {}).get("inputs") if isinstance(wd, dict) else None
    if not isinstance(wdi, dict) or len(wdi) != 1:
        bad.append("workflow_dispatch does not have exactly one input, the branch name: %s" % wdi)
    elif set((wd or {})) - {"inputs"}:
        bad.append("workflow_dispatch carries more than its one input: %s" % sorted(wd))
    else:
        (wdn, wdv), = wdi.items()
        if not isinstance(wdv, dict) or wdv.get("type", "string") != "string" or wdv.get("required") != "true" or "options" in wdv:
            bad.append("the one workflow_dispatch input %s is not a required free-text string (the branch name): %s" % (wdn, wdv))
wc = on.get("workflow_call")
if wc is None:
    bad.append("release.yml has no workflow_call trigger (main-candidate-rescan.yml calls it in snapshot mode)")
else:
    ins = (wc or {}).get("inputs") or {}
    if sorted(ins) != ["mode"] or ins["mode"].get("type") != "string" or ins["mode"].get("default") != "release":
        bad.append("workflow_call takes exactly one input, mode (type string, default release): %s" % ins)
    if (wc or {}).get("secrets"):
        bad.append("workflow_call declares secrets: the callers pass none")
if d.get("permissions") != {}:
    bad.append("the workflow-level permissions are not empty ({}): %s" % d.get("permissions"))
for k in ("env", "defaults"):
    if d.get(k):
        bad.append("release.yml has a workflow-level %s" % k)
if re.search(r"dry[-_]run", json.dumps(d)):
    bad.append("release.yml still names a dry run (the workflow_dispatch input is gone with the trigger)")
for jn, j in jobs.items():
    if jn not in HOTFIX_JOBS and jn != "release-failed" and re.search(r"refs/heads/|workflow_dispatch|'schedule'", str(j.get("if", ""))):
        bad.append("job %s has a condition on a branch push, a dispatch or the schedule, which cannot start a release any more: %s" % (jn, j.get("if")))

# ---- the job set and the graph (REQ-REL-017-AC2, AC11) ----------------------------------------------------------------------------------------------
for jn in REMOVED:
    if jn in jobs:
        bad.append("release.yml still has the removed job %s (REQ-REL-017-AC11: decide, patch-notes, patch-failed, sign-rebuild, release-compare and both persona jobs are gone)" % jn)
for jn in ALL_JOBS:
    if jn not in jobs:
        bad.append("release.yml has no job %s" % jn)
for old in ("build", "rebuild", "check-arm64", "rapk", "rapk-arm", "apk", "assemble", "freeze", "govulncheck-build"):
    if old in jobs:
        bad.append("release.yml still has the stage-era job %s (the jobs are %s)" % (old, ", ".join(ALL_JOBS)))
for jn in jobs:
    if jn not in ALL_JOBS and jn not in REMOVED and jn not in ("build", "rebuild", "check-arm64", "rapk", "rapk-arm", "apk", "assemble", "freeze", "govulncheck-build"):
        bad.append("job %s is not one of the jobs of REQ-REL-017-AC2: %s" % (jn, ", ".join(ALL_JOBS)))
if [jn for jn in jobs if jn not in HOTFIX_JOBS][:1] != ["verify"]:
    bad.append("verify is not the first job of the file: %s" % [jn for jn in jobs if jn not in HOTFIX_JOBS][:1])
for jn, want in NEEDS.items():
    if jn in jobs and sorted(needs_of(jobs[jn])) != sorted(want):
        bad.append("job %s needs %s, it must need exactly %s" % (jn, sorted(needs_of(jobs[jn])), sorted(want)))
for jn, want in NEEDS_AT_LEAST.items():
    if jn in jobs and not set(want) <= set(needs_of(jobs[jn])):
        bad.append("job %s must need at least %s: %s" % (jn, want, needs_of(jobs[jn])))
if "release-failed" in jobs and set(needs_of(jobs["release-failed"])) != (set(TAG_PATH) | set(HOTFIX_JOBS)) - {"release-failed"}:
    bad.append("release-failed must need every job of the tag path and the three hotfix jobs (%s): %s" % (", ".join(sorted((set(TAG_PATH) | set(HOTFIX_JOBS)) - {"release-failed"})), sorted(needs_of(jobs["release-failed"]))))
if "release-failed" in jobs and norm("github.event_name == 'workflow_dispatch'") not in norm(jobs["release-failed"].get("if", "")):
    bad.append("release-failed does not run after a failed hotfix start: its if does not name github.event_name == 'workflow_dispatch' (REQ-REL-018-AC11)")
def reach(jn, seen=None):
    seen = set() if seen is None else seen
    for n in needs_of(jobs.get(jn) or {}):
        if n not in seen:
            seen.add(n); reach(n, seen)
    return seen
for jn in TAG_PATH:
    if jn not in ("verify", "build-apk", "build-assemble") and jn in jobs and "verify" not in reach(jn):     # Build runs beside verify: a snapshot call skips verify and GitHub skips every job after a skipped one
        bad.append("job %s does not need verify, directly or through the jobs it needs (every job of the tag path but Build starts after verify)" % jn)
if "sign" in jobs and "compare" not in needs_of(jobs["sign"]):
    bad.append("sign must need compare: compare stops the run when the release images are not the candidate, and sign holds the identity token and the KMS key")
for jn in SIGN_JOBS:      # no path from the start reaches a job holding the identity token without passing compare
    if jn in jobs and "compare" in jobs and "compare" not in reach(jn):
        bad.append("job %s is reachable without passing compare: sign and sign-check run only after compare" % jn)
for jn in jobs:
    if jn in reach(jn):
        bad.append("job %s is in a needs cycle (compare needs verify and build-assemble only)" % jn)
if "check-govulncheck" in jobs and "check-govulncheck" in needs_of(jobs["check-govulncheck"]):
    bad.append("check-govulncheck needs itself")
for jn in CHAIN:
    j = jobs.get(jn)
    if not j:
        continue
    for k in ("continue-on-error", "secrets", "container", "services", "defaults"):
        if k in j:
            bad.append("chain job %s carries %s" % (jn, k))
    if "uses" in j:
        bad.append("chain job %s is a reusable-workflow call: the release is one file" % jn)
    ro = j.get("runs-on")
    if ro is None or (isinstance(ro, str) and not re.fullmatch(r"ubuntu-24\.04(-arm)?|\$\{\{\s*matrix\.[A-Za-z_-]+\s*\}\}", ro)):
        bad.append("chain job %s does not run on a GitHub-hosted ubuntu-24.04 runner: %s" % (jn, ro))
    if jn not in SIGN_JOBS and "env" in j:
        bad.append("chain job %s has a job-level env (only the sign jobs hold the three federation literals)" % jn)
    if "permissions" not in j:
        bad.append("chain job %s declares no permissions of its own" % jn)
for jn in ("merge", "release-failed", "live-test-release", "hostile-verify", "hostile-verdict"):
    if jn in jobs and "permissions" not in jobs[jn]:
        bad.append("job %s declares no permissions of its own" % jn)
    if jn in jobs and "uses" in jobs[jn]:
        bad.append("job %s is a reusable-workflow call: the release is one file" % jn)
# the guards: the gate G of build-apk (a tag run after verify, or a snapshot call), the guard S, the Check jobs' condition, the Rebuild jobs' snapshot-only condition
if "build-apk" in jobs:
    g = norm(jobs["build-apk"].get("if", ""))
    if "inputs.mode=='snapshot'" not in g or "startsWith(github.ref,'refs/tags/v')" not in g or "needs.verify" in g:
        bad.append("build-apk does not carry the gate G: it runs when inputs.mode == 'snapshot' or startsWith(github.ref, 'refs/tags/v') and names no needs.verify (Build runs beside verify): %s" % jobs["build-apk"].get("if"))
for jn in SIGN_JOBS + ["release"]:
    if jn in jobs and norm(jobs[jn].get("if", "")) != S:
        bad.append("guard S: %s does not carry the guard S exactly (it must run only on a v* tag push of release.yml itself, never in snapshot mode or under workflow_call): %s" % (jn, jobs[jn].get("if")))
if "verify" in jobs:      # REQ-REL-018-AC10: verify runs on a tag push only (a hotfix start has no tag, and inputs.mode is empty there)
    vf = norm(jobs["verify"].get("if", ""))
    if vf != S and not (NOT_SNAPSHOT in vf and norm("github.event_name == 'push'") in vf):
        bad.append("verify does not carry inputs.mode != 'snapshot' and github.event_name == 'push' (or the guard S) as its if: it runs on a tag push only (REQ-REL-018-AC10): %s" % jobs["verify"].get("if"))
if "verify" in jobs:      # REQ-REL-018-AC10: the job output hotfix, set from ./hotfix when it exists and from nothing otherwise
    vo = (jobs["verify"].get("outputs") or {}).get("hotfix")
    vm = re.fullmatch(r"\$\{\{\s*steps\.([A-Za-z_][A-Za-z_0-9-]*)\.outputs\.hotfix\s*\}\}", str(vo or ""))
    vstep = next((x for x in steps_of(jobs["verify"]) if vm and x.get("id") == vm.group(1)), None)
    if vo is None:
        bad.append("verify has no job output hotfix (REQ-REL-018-AC10): merge learns from it that the release is a hotfix's")
    elif not vm or vstep is None:
        bad.append("verify's job output hotfix does not come from the output hotfix of one of its own steps (${{ steps.<id>.outputs.hotfix }}): %s" % vo)
    else:
        vr = vstep.get("run") or ""
        if not (re.search(r"(\[\[?|test)\s+(-[fes])\s+\"?(\./)?hotfix\"?", vr) and re.search(r"hotfix=", vr) and "GITHUB_OUTPUT" in vr):
            bad.append("verify's step %s does not set hotfix through $GITHUB_OUTPUT from the file ./hotfix only when that file exists (a test -f hotfix, nothing set otherwise)" % vm.group(1))
for s in steps_of(jobs.get("release") or {}):
    if "contains(github.ref_name,'-')" in norm(s.get("if", "")):
        bad.append("candidate rule: a step of release carries a tag-name condition (the job's if decides for the whole job)")
for jn in CHECK_JOBS:
    if jn in jobs and norm(jobs[jn].get("if", "")) != NOT_SNAPSHOT:
        bad.append("the Check job %s does not carry exactly inputs.mode != 'snapshot': %s" % (jn, jobs[jn].get("if")))
for jn in REBUILD_JOBS:
    if jn in jobs and norm(jobs[jn].get("if", "")) != SNAPSHOT_ONLY:
        bad.append("%s does not run only in snapshot mode (its if is exactly inputs.mode == 'snapshot'): %s" % (jn, jobs[jn].get("if")))
if "build-assemble" in jobs and "if" in jobs["build-assemble"]:
    bad.append("build-assemble carries an if (Build runs through needs; only build-apk is gated)")
if "merge" in jobs and NOT_SNAPSHOT not in norm(jobs["merge"].get("if", "")):
    bad.append("merge does not carry inputs.mode != 'snapshot' in its if: it merges, so it never runs in snapshot mode")
if "release-failed" in jobs:
    f = norm(jobs["release-failed"].get("if", ""))
    if NOT_SNAPSHOT not in f or "always()" not in f or "'failure'" not in f or "needs.release.result=='cancelled'" not in f:
        bad.append("release-failed does not run, after any job failed or the release job was cancelled, outside snapshot mode (always() with 'failure' and needs.release.result == 'cancelled'): %s" % jobs["release-failed"].get("if"))
if "live-test-release" in jobs and NOT_SNAPSHOT not in norm(jobs["live-test-release"].get("if", "")):
    bad.append("live-test-release does not carry inputs.mode != 'snapshot' in its if")

# ---- every action pinned by full digest (REQ-CHAIN-001-AC1) ---------------------------------------------------------------------------------------
for jn, j in jobs.items():
    for s in steps_of(j):
        u = s.get("uses")
        if u and not re.fullmatch(r"[^@\s]+@" + HEX40, u):
            bad.append("job %s: the action %s is not pinned by a full digest" % (jn, u))

# ---- verify (REQ-REL-017-AC2) ------------------------------------------------------------------------------------------------------------------------
v = jobs.get("verify")
if v:
    if v.get("permissions") != {"contents": "read", "checks": "read", "packages": "read"}:
        bad.append("verify does not hold exactly contents read, checks read and packages read: %s" % v.get("permissions"))
    if "environment" in v or "id-token" in text_of(v):
        bad.append("verify is in an environment or holds an identity token: it holds none, since it runs before anything that holds a key")
    if re.search(r"\bsecrets\.", text_of(v)):
        bad.append("verify names a secret: it holds none")
    for s in steps_of(v):
        tok = (s.get("env") or {}).get("GH_TOKEN")
        if tok is not None and norm(tok) != norm("${{ github.token }}"):
            bad.append("verify's GH_TOKEN is not the run's own github.token: %s" % tok)
    ss = steps_of(v)
    if not ss or "actions/checkout@" not in str(ss[0].get("uses")) or (ss[0].get("with") or {}).get("persist-credentials") != "false" or (ss[0].get("with") or {}).get("fetch-depth") != "0":
        bad.append("verify: the first step is not the checkout with persist-credentials: false and fetch-depth: 0 (the tag, its commits and the remote branches must be there)")
    vs = [s for s in ss if re.search(r"bin/release-tag-verify\.sh", s.get("run") or "")]
    if len(vs) != 1:
        bad.append("verify does not run bin/release-tag-verify.sh in exactly one step")
    vu = [(n, p) for n, p in uploads(v) if p == "candidate.json"]
    if len(vu) != 1:
        bad.append("verify does not upload candidate.json as one artifact")

# ---- Check on a tag (REQ-REL-017-AC12) ------------------------------------------------------------------------------------------------------------
READ = {"contents": "read"}
if "check-govulncheck" in jobs:
    j = jobs["check-govulncheck"]
    if j.get("runs-on") != "ubuntu-24.04" or j.get("permissions") != READ or "strategy" in j:
        bad.append("check-govulncheck is not one job on ubuntu-24.04 with exactly contents read")
    ss = steps_of(j)
    if len(ss) != 5 or "actions/checkout@" not in str(ss[0].get("uses")) or (ss[0].get("with") or {}).get("persist-credentials") != "false" \
            or "install-scanner.sh go" not in (ss[1].get("run") or "") or "install-scanner.sh govulncheck" not in (ss[2].get("run") or "") \
            or "bin/pack-govulncheck.sh" not in (ss[3].get("run") or "") or "actions/upload-artifact@" not in str(ss[4].get("uses")):
        bad.append("check-govulncheck steps are not the checkout, the pinned Go install, the govulncheck build, the pack step and one upload")
if "check" in jobs:
    j = jobs["check"]
    if j.get("runs-on") != "ubuntu-24.04" or "strategy" in j or "matrix" in text_of(j):
        bad.append("check is not ONE job on the amd64 runner ubuntu-24.04 (no matrix, no arm64 leg): %s" % j.get("runs-on"))
    if j.get("permissions") != READ:
        bad.append("check does not hold exactly contents read (no identity token): %s" % j.get("permissions"))
    for k in ("container", "services", "env", "defaults", "secrets", "environment"):
        if k in j:
            bad.append("check carries %s" % k)
    if "outputs" in j:
        bad.append("check has job outputs: its record travels as an artifact: %s" % (j.get("outputs"),))
    wl = witness_lines(j)
    if [n for n, _, _ in wl] != ["scanners"]:
        bad.append("check does not have exactly one witnessed step, scanners: %s" % [n for n, _, _ in wl])
    elif re.search(r"acceptance|runtime|check-fips|check-artifacts|check-guide|check-scan|grype|osv", wl[0][2].get("run") or ""):
        bad.append("the scanners step of check runs more than the govulncheck check (no scanner, acceptance, runtime, FIPS, artifact or guide check runs in the release): %s" % wl[0][2].get("run"))
    inst = re.findall(r"bash bin/install-scanner\.sh (\S+)", runs_of(j))
    if inst != ["witness", "go"]:
        bad.append("check does not install, in this order, only witness and go with bin/install-scanner.sh (no grype, no osv-scanner): %s" % inst)
    if re.search(r"check-phase-arm64|check-phase-(scanners|acceptance|runtime)\.sh|ubuntu-24\.04-arm", text_of(j)):
        bad.append("check names an arm64 script, a per-phase script or the arm64 runner")
    ups = [n for n, _ in uploads(j)]
    if sorted(ups) != ["check-records-ubuntu-24.04", "check-results-ubuntu-24.04", "witness-check-ubuntu-24.04"]:
        bad.append("check does not upload exactly witness-check-ubuntu-24.04, check-results-ubuntu-24.04 and check-records-ubuntu-24.04 (one runner, one record): %s" % ups)
    if any((s.get("with") or {}).get("name") == "images" for s in steps_of(j) if "actions/download-artifact@" in str(s.get("uses"))):
        bad.append("check downloads the images artifact: the govulncheck check reads the Go code only")
if not os.path.exists(os.path.join(root, "bin/check-phase.sh")):
    bad.append("bin/check-phase.sh (the one Check script) does not exist")
if os.path.exists(os.path.join(root, "bin/check-phase-arm64.sh")):
    bad.append("bin/check-phase-arm64.sh still exists (no arm64 script remains)")
if os.environ.get("RELEASE_WF_SCRIPTS") == "1" and "check" in jobs:      # the script the scanners step runs, from the real tree
    for n, sc_, st in witness_lines(jobs["check"]):
        sp = os.path.join(root, sc_)
        t = open(sp).read() if os.path.exists(sp) else None
        if t is None or "check-govulncheck.py" not in t or re.search(r"check-(scan|acceptance|fips|artifacts|guide)\.sh|acceptance-|grype|osv-scanner", t):
            bad.append("the script of the scanners step (%s) does not run bin/check-govulncheck.py and nothing else of the old Check (scanners, acceptance, runtime, FIPS, artifact, guide)" % sc_)
SECOND_CHIP_CHECK = re.compile(r"(signed-witness-check|check-results|check-records|witness-check)-ubuntu-24\.04-arm|rec-check/ubuntu-24\.04-arm|rec-digests/ubuntu-24\.04-arm")   # the second chip's Check records only, never Build's arm64 apks
sc = jobs.get("sign-check")
if sc:
    t = runs_of(sc)
    if SECOND_CHIP_CHECK.search(text_of(sc)):
        bad.append("sign-check names the arm64 runner's Check records: it signs the one record of the one Check runner (Build's arm64 apks stay: release-signatures.sh signs them)")
    recs = re.findall(r"--record-dir (\S+)", t)
    if recs != ["rec-check/ubuntu-24.04/witness-scanners"]:
        bad.append("sign-check does not sign exactly the one record rec-check/ubuntu-24.04/witness-scanners: %s" % recs)
    wc_ = [(n, p) for n, p in downloads(sc) if n == "witness-check-ubuntu-24.04"]
    if wc_ != [("witness-check-ubuntu-24.04", "rec-check/ubuntu-24.04/witness-scanners")]:
        bad.append("sign-check must download witness-check-ubuntu-24.04 into exactly rec-check/ubuntu-24.04/witness-scanners (Check uploads the one directory witness-scanners and upload-artifact strips its name, so the artifact holds the files at its root): %s" % wc_)
    if len(re.findall(r"--expect-digests", t)) != 1:
        bad.append("sign-check does not pass exactly one --expect-digests list (one record)")
    if len(re.findall(r"bin/witness-sign-staged\.sh", t)) != 1:
        bad.append("sign-check does not run bin/witness-sign-staged.sh exactly once (one record)")
for jn in ("release-verify", "release"):
    j = jobs.get(jn)
    if j and SECOND_CHIP_CHECK.search(text_of(j)):
        bad.append("%s names the second chip's Check records: the release has one Check record" % jn)

# ---- compare, release-verify, release (REQ-REL-017-AC10) --------------------------------------------------------------------------------------
cp = jobs.get("compare")
if cp:
    if cp.get("permissions") != READ:
        bad.append("compare does not hold exactly contents read: %s" % cp.get("permissions"))
    if re.search(r"\bsecrets\.|GH_TOKEN|GITHUB_TOKEN|github\.token|environment|id-token", text_of(cp)):
        bad.append("compare names a secret, a token or an environment: it holds none")
    cand = [n for n, p in uploads(jobs.get("verify") or {}) if p == "candidate.json"]
    if not cand or cand[0] not in [n for n, p in downloads(cp)]:
        bad.append("compare does not download the artifact verify uploaded candidate.json in (%s)" % (cand[0] if cand else "none"))
    if not re.search(r"bin/release-candidate-compare\.sh\s+\S*candidate\.json\s+\S*digests\.json\b", runs_of(cp)):
        bad.append("compare does not run bin/release-candidate-compare.sh candidate.json against Build's digests.json")
for jn, j in (("release-verify", jobs.get("release-verify")), ("release", jobs.get("release"))):
    if j and re.search(r"rebuild|rapk|apk-compare|release-compare", text_of(j)):
        bad.append("%s still names a Rebuild record or an apk comparison (rebuild, rapk, apk-compare, release-compare): the release does not rebuild" % jn)

# ---- the sign jobs and the key (REQ-CHAIN-001-AC9, REQ-REL-017-AC11) ---------------------------------------------------------------------------------
SIGNING = re.compile(r"bin/release-signatures\.sh|witness-sign-staged\.sh|with-aws-token\.sh|chain-verify\.py\s+(?:-\S+\s+)*sign(?:-records)?(?:\s|$)")
for jn in SIGN_JOBS:
    j = jobs.get(jn)
    if not j:
        continue
    if j.get("environment") != "sign":
        bad.append("sign job %s is not in the environment sign: %s" % (jn, j.get("environment")))
    p = j.get("permissions")
    want = {"contents": "read", "id-token": "write"}
    if p != want:     # no packages, no registry write (REQ-REL-011-AC3 (a), REQ-CHAIN-005-AC5)
        bad.append("sign job %s does not hold exactly contents read and id-token write: %s" % (jn, p))
    env = j.get("env")
    if not isinstance(env, dict) or sorted(env) != sorted(KMS_ENV) or any(not str(env[k]).strip() or "${{" in str(env[k]) for k in KMS_ENV):
        bad.append("sign job %s does not carry exactly the three KMS federation literals %s as job env: %s" % (jn, KMS_ENV, env))
    for s in steps_of(j):
        if set(s.get("env") or {}) & set(KMS_ENV):
            bad.append("a step of %s carries a KMS federation literal (only the job does)" % jn)
    if "with" in j or j.get("secrets"):
        bad.append("sign job %s takes an input or a secret" % jn)
    if "needs.build-assemble.outputs.digests" not in text_of(j):
        bad.append("sign job %s does not read Build's digests through needs.build-assemble.outputs.digests" % jn)
    if not SIGNING.search(runs_of(j)):
        bad.append("sign job %s runs no signing command" % jn)
    if "chain-verify.py sign-records" not in re.sub(r"\s+", " ", runs_of(j).replace("\\\n", " ")):
        bad.append("sign job %s does not run chain-verify.py sign-records" % jn)
# S2: sign-check makes every signature of the release on every tag run (bin/release-signatures.sh), from Build's outputs, and hands them over as the artifact release-signed
if sc:
    rs = [s for s in steps_of(sc) if (s.get("run") or "").strip() == "bash bin/release-signatures.sh"]
    if len(rs) != 1 or "if" in rs[0] or rs[0].get("env"):
        bad.append("sign-check does not run `bash bin/release-signatures.sh` exactly once, with no step if and no step env")
    ups = [s for s in steps_of(sc) if "actions/upload-artifact@" in str(s.get("uses")) and (s.get("with") or {}).get("name") == "release-signed"]
    if len(ups) != 1 or str((ups[0].get("with") or {}).get("path", "")).rstrip("/") != "release-signed" or "if" in ups[0]:
        bad.append("sign-check does not upload release-signed from release-signed/ exactly once, with no step if")
    if re.search(r"\bsecrets\.|DOCKERHUB|GH_TOKEN|GITHUB_TOKEN|github\.token|packages", text_of(sc)):
        bad.append("sign-check names a secret, a registry credential (DOCKERHUB_*, GH_TOKEN), the run's token or packages write: it holds none")
TAGSIGNING = re.compile(r"tag-sign-prepare\.sh|tag-sign-kms\.sh|tag-sign\.py")      # REQ-REL-018-AC3: sign-tag is the only job that makes or signs a tag object
for jn, j in jobs.items():
    if jn not in ("sign-tag",) and TAGSIGNING.search(runs_of(j)):
        bad.append("job %s runs a tag-signing script (tag-sign-prepare.sh, tag-sign-kms.sh, tag-sign.py): sign-tag is the only job that signs a tag" % jn)
    if jn in SIGN_JOBS or jn == "sign-tag":
        continue
    t = text_of(j)
    if j.get("environment") == "sign":
        bad.append("job %s is in the environment sign, which only sign and sign-check carry" % jn)
    for k in KMS_ENV:
        if re.search(r"\b%s\b" % k, t):
            bad.append("job %s names %s: only the sign jobs carry the KMS federation" % (jn, k))
    if SIGNING.search(runs_of(j)):
        bad.append("job %s runs a signing command (the signing subcommand and bin/release-signatures.sh belong to the sign jobs)" % jn)
# the holders of the identity token (REQ-REL-017-AC11): sign and sign-check; live-test-release keeps its own federation in the environment live-test (it is one of the AC2 jobs, "as before")
def holds_id_token(j):
    p = j.get("permissions")
    return p == "write-all" or (isinstance(p, dict) and "id-token" in p)
holders = sorted(jn for jn, j in jobs.items() if holds_id_token(j))
if not set(SIGN_JOBS) <= set(holders) or not set(holders) <= set(SIGN_JOBS) | {"live-test-release", "sign-tag", "scan"}:
    bad.append("the jobs holding id-token are %s: only sign, sign-check and sign-tag (REQ-REL-018-AC3) do (and live-test-release, with its own federation, and scan, the release gate in the environment agent)" % holders)
if "live-test-release" in jobs and jobs["live-test-release"].get("environment") != "live-test":
    bad.append("live-test-release is not in the environment live-test")
idp = os.path.join(root, ".github/policy/id-token-jobs.json")
if os.path.exists(idp):
    listed = sorted(r["job"] for r in json.load(open(idp)).get("jobs", []) if r.get("workflow") == "release.yml")
    if listed != holders:
        bad.append(".github/policy/id-token-jobs.json lists %s for release.yml, the holders are %s (it lists exactly them)" % (listed, holders))
else:
    bad.append(".github/policy/id-token-jobs.json does not exist")
rel = jobs.get("release") or {}
# S2: the release job runs its six steps under bin/witnessed.sh (a throwaway key), postverify before assets, holds no KMS role, only contents write and packages write, and downloads Sign's release-signed
if rel:
    if [(n, sc_) for n, sc_, _ in witness_lines(rel)] != RELEASE_STEPS or re.search(r"bin/witnessed-local\.sh", runs_of(rel)):
        bad.append("the release job does not run exactly release-verify, release-apks, release-publish, release-sign, release-postverify and release-assets, in that order, through bin/witnessed.sh")
    if rel.get("permissions") != {"contents": "write", "packages": "write"}:
        bad.append("the release job does not hold exactly contents write and packages write: %s" % rel.get("permissions"))
    for st in ("release-publish", "release-sign"):
        pub = [s for n, sc_, s in witness_lines(rel) if n == st]
        if pub and sorted(pub[0].get("env") or {}) != ["DOCKERHUB_TOKEN", "DOCKERHUB_USERNAME", "GH_TOKEN"]:
            bad.append("the %s step of the release job does not carry exactly DOCKERHUB_USERNAME, DOCKERHUB_TOKEN and GH_TOKEN as env: %s" % (st, sorted((pub[0].get("env") or {}))))
    if ("release-signed", "release-signed") not in downloads(rel):
        bad.append("the release job does not download release-signed into release-signed (the signatures Sign made, which release-sign checks before it pushes them)")
    for s in steps_of(rel):    # REQ-CHAIN-007-AC2: no step up to and including the release job's release-verify has an env key; the credentials reach release-publish, release-sign and release-assets only
        if s.get("env") and not re.search(r"witnessed\.sh release-(publish|sign|assets) ", s.get("run") or ""):
            bad.append("a step of the release job other than release-publish, release-sign and release-assets carries env: %s" % sorted(s["env"]))
    if holds_id_token(rel):
        bad.append("the release job holds an identity token (id-token): it holds no key role")
    if rel.get("permissions") == "write-all":
        bad.append("the release job holds write-all")
# no other file's job names the key role (persona-uat.yml, the live tests, every other workflow)
for f in sorted(glob.glob(os.path.join(WF, "*.y*ml"))):
    b = os.path.basename(f)
    if b == "release.yml" or b == os.path.basename(path):
        continue
    t = open(f).read()
    if re.search(r"\bRELEASE_KMS_KEY_REF\b|fosterstack-cache-release-signing|environment:\s*sign\s*$", t, re.M):
        bad.append("%s names the key role or the environment sign" % b)

# ---- scan, the release gate (REQ-REL-017-AC18) ------------------------------------------------------------------------------------------------------
pol_path = os.path.join(root, ".github/policy/scanners.json")
pol = json.load(open(pol_path)) if os.path.exists(pol_path) else {}
if pol.get("ci") != ["grype", "osv-scanner"]:
    bad.append("scanners.json does not list ci as exactly grype and osv-scanner: %s" % pol.get("ci"))
if pol.get("release") != ["inspector", "scout", "google"]:
    bad.append("scanners.json does not list release as exactly inspector, scout and google: %s" % pol.get("release"))
sc_job = jobs.get("scan")
if sc_job:
    if sorted(needs_of(sc_job)) != ["build-assemble", "compare"]:
        bad.append("scan does not need exactly build-assemble and compare: %s" % needs_of(sc_job))
    if NOT_SNAPSHOT not in norm(sc_job.get("if", "")):
        bad.append("scan does not carry inputs.mode != 'snapshot' in its if: it holds a federation and never runs in snapshot mode")
    if sc_job.get("environment") != "agent":
        bad.append("scan is not in the environment agent: %s" % sc_job.get("environment"))
    if sc_job.get("permissions") != {"contents": "read", "id-token": "write"}:
        bad.append("scan does not hold exactly contents read and id-token write: %s" % sc_job.get("permissions"))
    if "env" in sc_job:
        bad.append("scan has a job-level env: tokens and secrets reach steps through the step's env or with only")
    if re.search(r"AWS_ROLE_ARN|RELEASE_KMS_KEY_REF|release-signing|bin/release-signatures", text_of(sc_job)):
        bad.append("scan names the release signing key or role")
    other = sorted(set(m.lower() for m in re.findall(r"\b(grype|osv-scanner|trivy|snyk)\b", text_of(sc_job), re.I)))
    if other:
        bad.append("scan names a scanner other than inspector, scout and google: %s" % other)
    tallies = [s for s in steps_of(sc_job) if re.search(r"bin/panel\.py\s+tally\b", s.get("run") or "")]
    if not tallies:
        bad.append("scan does not run bin/panel.py tally")
    if any("--gate" not in t["run"] for t in tallies):
        bad.append("scan runs bin/panel.py tally without --gate: it is the release gate")
    for s in steps_of(sc_job):
        if re.search(r"\$\{\{[^}]*(secrets\.|token)[^}]*\}\}", s.get("run") or "", re.I):
            bad.append("scan puts a secret or token expression in script text (it belongs under env: or with:): %s" % (s.get("name") or (s.get("run") or "")[:40]))
        u = s.get("uses")
        if u and not re.fullmatch(r"[^@\s]+@" + HEX40, u):
            bad.append("scan: the action %s is not pinned to a 40-hex commit" % u)
else:
    bad.append("release.yml has no job scan (REQ-REL-017-AC18)")
if "sign" in jobs and "scan" not in needs_of(jobs["sign"]):
    bad.append("sign does not need scan: nothing is signed unless the scanners passed")

# ---- merge (REQ-REL-017-AC15) -----------------------------------------------------------------------------------------------------------------------------
m = jobs.get("merge")
if m:
    if m.get("environment") != "release-merge":
        bad.append("merge is not in the environment release-merge: %s" % m.get("environment"))
    if m.get("permissions") != READ:
        bad.append("merge does not hold exactly contents read: %s" % m.get("permissions"))
    if holds_id_token(m) or re.search(r"AWS_|KMS|DOCKERHUB|packages|id-token|ACTIONS_ID_TOKEN", text_of(m)):
        bad.append("merge holds a key, an identity token or a registry credential (AWS_, KMS, DOCKERHUB, packages, id-token): it holds none")
    if "env" in m:
        bad.append("merge has a job-level env")
    ms = steps_of(m)
    toks = [s for s in ms if str(s.get("uses", "")).startswith("actions/create-github-app-token@")]
    if len(toks) != 1:
        bad.append("merge does not mint the auditor App's token with actions/create-github-app-token exactly once")
    else:
        w = toks[0].get("with") or {}
        perms = {k: v for k, v in w.items() if k.startswith("permission-")}
        if perms != {"permission-contents": "write", "permission-workflows": "write"}:
            bad.append("the App token of merge is not for contents write and workflows write alone: %s" % perms)
        if w.get("repositories") not in ("cache", "${{ github.event.repository.name }}"):
            bad.append("the App token of merge is not for this repository alone (repositories: cache): %s" % w.get("repositories"))
        if norm(w.get("app-id", "")) != norm("${{ secrets.RELEASE_MERGE_APP_ID }}") or norm(w.get("private-key", "")) != norm("${{ secrets.RELEASE_MERGE_APP_PRIVATE_KEY }}"):
            bad.append("the App token of merge is not made from the release-merge App's secrets RELEASE_MERGE_APP_ID and RELEASE_MERGE_APP_PRIVATE_KEY")
        tid = toks[0].get("id")
        if not tid or not any("steps.%s.outputs.token" % tid in text_of(s) for s in ms if s is not toks[0]):
            bad.append("no step of merge uses the App token (steps.<id>.outputs.token)")
    others = [s for s in ms if re.search(r"\bsecrets\.", text_of(s)) and s not in toks]
    if others:
        bad.append("a step of merge other than the token step names a secret")
    calls = []   # (target, source token, mode, step) of every bin/release-merge.sh call, in order
    for s in ms:
        for mm in re.finditer(r"bin/release-merge\.sh\s+(\S+)\s+(\"[^\"]*\"|'[^']*'|\S+)\s+(\S+)", s.get("run") or ""):
            calls.append((mm.group(1), mm.group(2).strip("\"'"), mm.group(3), s))
    if [(c[0], c[2]) for c in calls] != [("main", "incoming"), ("develop", "keep")]:
        bad.append("merge does not run bin/release-merge.sh main <tagged commit> incoming and then bin/release-merge.sh develop <main> keep, in that order: %s" % [(c[0], c[2]) for c in calls])
    elif True:
        src, st = calls[0][1], calls[0][3]
        var = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z_0-9]*)\}?", src)
        val = (st.get("env") or {}).get(var.group(1), "") if var else src
        if not re.search(r"github\.sha|needs\.verify\.outputs|GITHUB_SHA", val + (" GITHUB_SHA" if var and var.group(1) == "GITHUB_SHA" else "")):
            bad.append("merge does not merge the TAGGED commit (github.sha or verify's output) into main: its source is %r" % src)
    if re.search(r"origin/release/|refs/heads/release|release/v", runs_of(m)):
        bad.append("merge names the release branch: it merges the tagged commit, never the branch tip")
rf = jobs.get("release-failed")
if rf:
    if rf.get("permissions") != {"contents": "read", "issues": "write"}:
        bad.append("release-failed does not hold exactly contents read and issues write: %s" % rf.get("permissions"))
    t = runs_of(rf)
    if "gh issue create" not in t:
        bad.append("release-failed does not open an issue (gh issue create)")
    if not re.search(r"GITHUB_REF_NAME|github\.ref_name", t + text_of(rf)) or "github.run_id" not in text_of(rf) or not re.search(r"needs\.release\.result|RELEASE_RESULT", text_of(rf)):
        bad.append("the issue of release-failed does not name the tag, the result and the run (github.ref_name, needs.release.result, github.run_id)")
    if re.search(r"gh run rerun|gh workflow run|gh api|gh run watch|git push|git tag", t):
        bad.append("release-failed retries or writes something other than the one issue: nothing retries")
    if holds_id_token(rf) or "environment" in rf:
        bad.append("release-failed holds an identity token or an environment")
    # REQ-REL-018-AC11: the three issue texts (hotfix start, cancelled tag run, failed tag run), in the order of the if / elif / else
    parts = re.split(r"\n\s*(?:elif|else)\b", t)
    if len(parts) != 3:
        bad.append("release-failed does not open one issue from three texts (the hotfix start, the cancelled tag run, the failed tag run: if / elif / else): %d parts" % len(parts))
    else:
        hb, cb, fb = parts
        for w in ("no retry", "once the cause is fixed"):
            if w in hb.lower():
                bad.append("the hotfix issue of release-failed still says '%s': it says how the hotfix is started again" % w)
        for w, label in (("started again", "the hotfix is started again"), ("Release on main", "by running Release on main"), ("same branch", "with the same branch")):
            if w not in hb:
                bad.append("the hotfix issue of release-failed does not say %s ('%s')" % (label, w))
        if not re.search(r"replace", hb) or "tag" not in hb or "draft release" not in hb:
            bad.append("the hotfix issue of release-failed does not say that the start replaces the unreleased tag and its draft release")
        for nm, b in (("cancelled", cb), ("failed", fb)):
            if not all(w in b for w in ("started again", "Release on main", "hotfix branch")) or "replaced" not in b or "published" not in b or "not replaced" not in b:
                bad.append("the %s tag-run issue of release-failed lacks the sentence: a hotfix is started again by running Release on main with its hotfix branch, its unreleased tag is replaced, a published release is not replaced" % nm)

# ---- verify, compare and merge install no tool and pin their actions (REQ-REL-017-AC17) ---------------------------------------------------------------
INSTALL = re.compile(r"install-scanner\.sh|install-build-tools|apt-get|\bapt\b|pip3? install|npm (install|i)\b|go install|\bcurl\b|\bwget\b|\bsudo\b|brew install|dpkg -i")
KEYLESS = re.compile(r"cosign (sign|attest)|gitsign|fulcio|COSIGN_EXPERIMENTAL|identity-token|sigstore|keyless", re.I)
for jn in ("verify", "compare", "merge"):
    j = jobs.get(jn)
    if not j:
        continue
    if INSTALL.search(runs_of(j)):
        bad.append("%s installs a tool (it uses git, gh, jq, skopeo and python3 as the runner has them): %s" % (jn, INSTALL.search(runs_of(j)).group(0)))
    for s in steps_of(j):
        u = str(s.get("uses", ""))
        if u and not re.match(r"actions/(checkout|download-artifact|upload-artifact|create-github-app-token)@", u):
            bad.append("%s uses the action %s: only checkout, download-artifact, upload-artifact and create-github-app-token are allowed there (no tool installs)" % (jn, u))
    if KEYLESS.search(text_of(j)):
        bad.append("%s signs or names keyless signing (%s)" % (jn, KEYLESS.search(text_of(j)).group(0)))
if os.environ.get("RELEASE_WF_SCRIPTS") == "1":      # the three scripts, from the real tree
    for sname, jn in (("release-tag-verify.sh", "verify"), ("release-candidate-compare.sh", "compare"), ("release-merge.sh", "merge")):
        sp = os.path.join(root, "bin", sname)
        if not os.path.exists(sp):
            bad.append("bin/%s does not exist (the job %s runs it)" % (sname, jn)); continue
        t = open(sp).read()
        t = "\n".join(l for l in t.split("\n") if not l.lstrip().startswith("#"))
        if INSTALL.search(t):
            bad.append("bin/%s installs a tool: %s" % (sname, INSTALL.search(t).group(0)))
        if KEYLESS.search(t):
            bad.append("bin/%s signs or names keyless signing: %s" % (sname, KEYLESS.search(t).group(0)))
if os.environ.get("RELEASE_WF_RAW") == "1":      # the version comment after each pinned hash is a comment, which the parsed file does not hold: read the text
    cur = None
    for line in open(path).read().split("\n"):
        mj = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if mj:
            cur = mj.group(1)
        if cur in ("verify", "compare", "merge", "scan") and re.match(r"^\s*(-\s+)?uses:", line) and not re.search(r"uses:\s+\S+@" + HEX40 + r"\s+#\s*\S+", line):
            bad.append("%s: the action line is not pinned to a full commit hash with its version comment: %s" % (cur, line.strip()))

# ---- the snapshot reach (REQ-CHAIN-004-AC14, REQ-REL-017-AC1): every job that signs, publishes, merges or holds a write, an identity token, an environment or a secret carries the snapshot guard ----
def requests_write(j):
    p = j.get("permissions")
    if p == "write-all":
        return True
    return isinstance(p, dict) and any(v == "write" or k == "id-token" for k, v in p.items())
for jn, j in jobs.items():
    if jn in HOTFIX_JOBS and hotfix_guarded(j):      # a called copy (snapshot mode) has the caller's workflow_ref and never matches the guard: judged in the hotfix section
        continue
    if (requests_write(j) or j.get("environment") or re.search(r"\bsecrets\.", text_of(j))) and NOT_SNAPSHOT not in norm(j.get("if", "")):
        bad.append("job %s requests a write, an identity token, an environment or a secret and is reachable in snapshot mode or under workflow_call (its if lacks inputs.mode != 'snapshot')" % jn)

# ---- no other workflow is called (the persona calls are gone, REQ-REL-017-AC11) ------------------------------------------------------------------
for jn, j in jobs.items():
    if j.get("uses"):
        bad.append("job %s calls %s: release.yml calls no workflow file (the persona-uat.yml calls are gone with the persona jobs)" % (jn, j["uses"]))

# ---- Build (REQ-CHAIN-004-AC1, AC12, AC19) ----------------------------------------------------------------------------------------------------------
def step_names_ok(jn, j, mode_input=True):
    ss = steps_of(j)
    if len(ss) < 2 or "actions/checkout@" not in str(ss[0].get("uses")) or (ss[0].get("with") or {}).get("persist-credentials") != "false":
        bad.append("%s: the first step is not the checkout with persist-credentials: false" % jn)
    g = ss[1] if len(ss) > 1 else {}
    if "inputs.mode" not in text_of(g.get("env") or {}) or not g.get("run"):
        bad.append("%s: the step right after the checkout is not the mode guard (env MODE from inputs.mode, a run that refuses any other value)" % jn)
if "build-apk" in jobs:
    j = jobs["build-apk"]
    if matrix_runners(j) != RUNNERS:
        bad.append("build-apk is not a matrix over the two native runners %s: %s" % (RUNNERS, matrix_runners(j)))
    if j.get("permissions") != READ:
        bad.append("build-apk does not hold exactly contents read: %s" % j.get("permissions"))
if "build-assemble" in jobs:
    j = jobs["build-assemble"]
    if j.get("runs-on") != "ubuntu-24.04" or j.get("permissions") != READ or "strategy" in j:
        bad.append("build-assemble is not one job on ubuntu-24.04 with exactly contents read: %s %s" % (j.get("runs-on"), j.get("permissions")))
SNAP = {"build-apk": ("snapshot-apk", "bin/build-stage-snapshot-apk.sh", "apk", "bin/build-stage-apk.sh"),
        "build-assemble": ("snapshot-build", "bin/build-stage-assemble.sh", "build", "bin/build-stage-assemble.sh"),
        "rebuild-apk": ("snapshot-rapk", "bin/build-stage-snapshot-rebuild-apk.sh", "rapk", "bin/build-stage-rebuild-apk.sh"),
        "rebuild-assemble": ("snapshot-rebuild", "bin/build-stage-assemble.sh", "rebuild", "bin/build-stage-assemble.sh")}
# the two assemble jobs run ONE script, told the stage by its first argument: (snapshot step's argument, release step's argument)
STAGE_ARG = {"build-assemble": ("snapshot-apk", "apk"), "rebuild-assemble": ("snapshot-rapk", "rapk")}
def witness_arg(step, name):   # the word after the script of the witnessed(-local).sh line that names `name`, or None
    m = re.search(r"bash bin/witnessed(?:-local)?\.sh %s \S+ (\S+)" % re.escape(name), step.get("run") or "")
    return m.group(1) if m else None
for jn, (sstep, sscript, rstep, rscript) in SNAP.items():
    j = jobs.get(jn)
    if not j:
        continue
    step_names_ok(jn, j)
    if jn.startswith("rebuild-") and j.get("permissions") != READ:
        bad.append("%s does not hold exactly contents read: %s" % (jn, j.get("permissions")))
    for k in ("container", "services", "env", "defaults", "secrets", "continue-on-error"):
        if k in j:
            bad.append("%s carries %s" % (jn, k))
    p = j.get("permissions") or {}
    if "id-token" in p or p.get("packages") == "write":
        bad.append("%s holds an id-token or packages write" % jn)
    wl = witness_lines(j)
    by = {n: (sc_, st) for n, sc_, st in wl}
    if len(wl) != 2 or set(by) != {sstep, rstep}:
        bad.append("%s does not have exactly the two Witness steps %s and %s: %s" % (jn, rstep, sstep, [n for n, _, _ in wl])); continue
    if by[sstep][0] != sscript or by[rstep][0] != rscript:
        bad.append("%s: a Witness step runs another script than %s / %s" % (jn, rscript, sscript))
    if jn in STAGE_ARG and (witness_arg(by[sstep][1], sstep), witness_arg(by[rstep][1], rstep)) != STAGE_ARG[jn]:
        bad.append("%s: a Witness step passes another stage argument than %s (snapshot step) / %s (release step)" % (jn, STAGE_ARG[jn][0], STAGE_ARG[jn][1]))
    sif, rif = norm(by[sstep][1].get("if", "")), norm(by[rstep][1].get("if", ""))
    if "inputs.mode" not in sif or "snapshot" not in sif or sif == rif:
        bad.append("%s: the snapshot Witness step %s is not gated by the mode" % (jn, sstep))
    if "inputs.mode" not in rif or not (rif == norm("inputs.mode != 'snapshot'") or rif == norm("inputs.mode == 'release'")):
        bad.append("%s: the release Witness step %s is not gated by the mode" % (jn, rstep))
    if "GH_TOKEN" in text_of(by[sstep][1]) or re.search(r"\bsecrets\.", text_of(by[sstep][1])):
        bad.append("%s: the snapshot Witness step %s carries a token or a secret (no GH_TOKEN, no gh call in snapshot mode)" % (jn, sstep))
    if jn in ("build-apk", "rebuild-apk") and matrix_runners(j) != RUNNERS:
        bad.append("%s is not ONE job with a matrix over both chips %s: %s" % (jn, RUNNERS, matrix_runners(j)))
    if jn in ("build-assemble", "rebuild-assemble") and j.get("runs-on") != "ubuntu-24.04":
        bad.append("%s does not run on ubuntu-24.04" % jn)
# the hostile Build step runs in every build (REQ-CHAIN-004-AC19)
hostile = [(jn, s) for jn in BUILD_JOBS if jn in jobs for s in steps_of(jobs[jn]) if "chain-hostile-step.sh" in (s.get("run") or "")]
if len(hostile) != 1:
    bad.append("the hostile Build step (bin/chain-hostile-step.sh) is not run by exactly one step of the Build jobs: %d" % len(hostile))
for jn, s in hostile:
    if "if" in s:
        bad.append("the hostile Build step in %s carries a condition (it runs in every build): %s" % (jn, s.get("if")))
    if s.get("env") or re.search(r"\bsecrets\.|GH_TOKEN|GITHUB_TOKEN", text_of(s)):
        bad.append("the hostile Build step in %s holds a token or an env" % jn)
for jn in BUILD_JOBS:
    j = jobs.get(jn)
    if not j:
        continue
    t = text_of(j)
    if re.search(r"inputs\.hostile|\bhostile\s*:|contains\(github\.ref_name,\s*'-rc'\)", t):
        bad.append("%s still makes the hostile step depend on a release-candidate tag or a hostile input" % jn)
    for s in steps_of(j):
        if "hostile" in (s.get("name") or "") and "if" in s:
            bad.append("the step %r of %s carries a condition: the hostile step and its upload run in every build" % (s.get("name"), jn))
if "build-assemble" in jobs and (jobs["build-assemble"].get("outputs") or {}).get("hostile"):
    bad.append("build-assemble exposes a hostile output")
if "hostile" in ((wc or {}).get("inputs") or {}):
    bad.append("workflow_call still takes a hostile input")

# ---- Rebuild, which only the snapshot callers run (REQ-CHAIN-005-AC1): rebuild-apk is ONE job over both chips -----------------------------------------
for jn in REBUILD_JOBS:   # both start from Build's UNSIGNED record, in release and snapshot mode alike
    if jn in jobs:
        rec = [s for s in steps_of(jobs[jn]) if "actions/download-artifact@" in str(s.get("uses")) and "witness-build" in str((s.get("with") or {}).get("name"))]   # an expression that picks between the two names counts as a name
        if len(rec) != 1 or (rec[0].get("with") or {}).get("name") != "witness-build" or str((rec[0].get("with") or {}).get("path", "")).rstrip("/") != "witness-build" or "if" in rec[0]:
            bad.append("%s does not download the unsigned record artifact witness-build exactly once into witness-build/ with no condition (never signed-witness-build, no mode conditional): %s" % (jn, [(s.get("with"), s.get("if")) for s in rec]))
        if "signed-witness-build" in text_of(jobs[jn]):
            bad.append("%s names signed-witness-build (Rebuild needs Build only, so it cannot need Sign)" % jn)
if "rebuild-apk" in jobs:
    j = jobs["rebuild-apk"]
    if "outputs" in j:
        bad.append("rebuild-apk has job outputs (a matrix job keeps one output per key): its records travel as one artifact per architecture: %s" % (j.get("outputs"),))
    ups = [n for n, _ in uploads(j)]
    if not any(u.startswith("rebuild-records-") for u in ups):
        bad.append("rebuild-apk does not upload one record artifact per architecture (rebuild-records-<runner>): %s" % ups)
for jn in SIGN_JOBS:
    if jn in jobs and re.search(r"needs\.(check|rebuild-apk)\.outputs", text_of(jobs[jn])):
        bad.append("sign job %s reads record digests from needs.%s.outputs: it reads the downloaded record artifacts" % (jn, "check or rebuild-apk"))

# ---- who may call release.yml (REQ-CHAIN-003-AC5, REQ-CHAIN-004-AC14), over the real directory ---------------------------------------------------------------
if os.path.basename(path) == "release.yml" or os.environ.get("RELEASE_WF_CALLERS") == "1":
    for f in sorted(glob.glob(os.path.join(WF, "*.y*ml"))):
        b = os.path.basename(f)
        w = load(f) or {}
        for jn, j in ((w.get("jobs") or {}) if isinstance(w.get("jobs"), dict) else {}).items():
            refs = [str(j.get("uses", ""))] + [str(s.get("uses", "")) for s in steps_of(j)]
            for r in refs:
                if re.search(r"\.github/workflows/release\.ya?ml", r) and b != "main-candidate-rescan.yml":
                    bad.append("%s job %s calls release.yml: only main-candidate-rescan.yml may, in snapshot mode" % (b, jn))
                if re.search(r"\.github/workflows/stage-", r):
                    bad.append("%s job %s calls a stage-*.yml file" % (b, jn))
                m = re.fullmatch(r"\./\.github/workflows/([^@\s]+)", r)
                if m and not os.path.exists(os.path.join(WF, m.group(1))):
                    bad.append("%s job %s calls %s, which does not exist" % (b, jn, m.group(1)))
# ---- the hotfix start (REQ-REL-018-AC1, AC2, AC3, AC10) -----------------------------------------------------------------------------------------------
def mentions_input(s, name):    # an expression that reads the dispatch input `name`
    return bool(re.search(r"(github\.event\.inputs|inputs)\.%s\b" % re.escape(name), s))
hf_inputs = (on.get("workflow_dispatch") or {}).get("inputs") if isinstance(on.get("workflow_dispatch"), dict) else None
hf_name = next(iter(hf_inputs)) if isinstance(hf_inputs, dict) and len(hf_inputs) == 1 else None
for jn in HOTFIX_JOBS:           # AC1: only for the dispatch, only on main, only for this repository's own release.yml
    j = jobs.get(jn)
    if j is None:
        continue
    if not hotfix_guarded(j):
        bad.append("hotfix job %s does not carry all three conditions in its if: github.event_name == 'workflow_dispatch', github.ref == 'refs/heads/main' and startsWith(github.workflow_ref, format('{0}/.github/workflows/release.yml@', github.repository)): %s" % (jn, j.get("if")))
    if "inputs.mode" in norm(j.get("if", "")):
        bad.append("hotfix job %s decides on inputs.mode: a snapshot call is kept out by the workflow_ref condition" % jn)
    if j.get("runs-on") != "ubuntu-24.04" or "continue-on-error" in j or "container" in j or "services" in j or "uses" in j or "strategy" in j or "secrets" in j:
        bad.append("hotfix job %s is not a plain job on ubuntu-24.04 (no continue-on-error, container, services, matrix or reusable call): %s" % (jn, j.get("runs-on")))
    if "permissions" not in j:
        bad.append("hotfix job %s declares no permissions of its own" % jn)
    for s in steps_of(j):
        ref = (s.get("with") or {}).get("ref")
        if "actions/checkout@" in str(s.get("uses")) and ref is not None and norm(ref) not in (norm("${{ github.sha }}"), norm("${{ github.ref }}")):
            bad.append("hotfix job %s checks out %s: it runs main's own code, never a step of the branch's (the checkout takes no ref other than the run's own)" % (jn, ref))
        if hf_name and mentions_input(s.get("run") or "", hf_name):
            bad.append("hotfix job %s splices the branch name into a script (${{ inputs.%s }} in a run text): it passes it as an environment value" % (jn, hf_name))
        if re.search(r"\$\{\{[^}]*(inputs|github\.event|head_ref|ref_name)", s.get("run") or ""):
            bad.append("hotfix job %s splices an expression that can carry the branch name into script text: %s" % (jn, (s.get("run") or "")[:120]))
# concurrency (AC1): two hotfix starts never run at once, and the running one is not cancelled
def conc(o):
    c = o.get("concurrency")
    return {"group": c} if isinstance(c, str) else c
wfc = conc(d)
jcs = [conc(jobs[jn]) for jn in HOTFIX_JOBS if jn in jobs]
if wfc is None and (len(jcs) != len(HOTFIX_JOBS) or any(c is None for c in jcs) or len({str((c or {}).get("group")) for c in jcs}) != 1):
    bad.append("no concurrency group serialises the hotfix starts: set one on the workflow, or the same one on hotfix-check, sign-tag and cut")
for c in [wfc] + jcs:
    if c is not None and (not c.get("group") or str(c.get("cancel-in-progress", "false")).lower() not in ("false", "")):
        bad.append("a hotfix concurrency group is missing its group or cancels the run in progress: %s" % c)
hc = jobs.get("hotfix-check")
if hc:      # AC2
    if hc.get("needs"):
        bad.append("hotfix-check needs %s: it needs nothing" % hc.get("needs"))
    if hc.get("permissions") != {"contents": "read", "checks": "read", "packages": "read"}:
        bad.append("hotfix-check does not hold exactly contents read, checks read and packages read: %s" % hc.get("permissions"))
    if "environment" in hc or "id-token" in text_of(hc) or re.search(r"\bsecrets\.", text_of(hc)):
        bad.append("hotfix-check is in an environment, holds an identity token or names a secret: it holds none")
    for s in steps_of(hc):
        tok = (s.get("env") or {}).get("GH_TOKEN")
        if tok is not None and norm(tok) != norm("${{ github.token }}"):
            bad.append("hotfix-check's GH_TOKEN is not the run's own github.token: %s" % tok)
    ss = steps_of(hc)
    if not ss or "actions/checkout@" not in str(ss[0].get("uses")) or (ss[0].get("with") or {}).get("persist-credentials") != "false" or (ss[0].get("with") or {}).get("fetch-depth") != "0":
        bad.append("hotfix-check: the first step is not the checkout with persist-credentials: false and fetch-depth: 0 (the whole history with the tags and the remote branches)")
    vs = [s for s in ss if re.search(r"bin/release-tag-verify\.sh", s.get("run") or "")]
    if len(vs) != 1:
        bad.append("hotfix-check does not run bin/release-tag-verify.sh in exactly one step")
    else:
        run, env = vs[0].get("run") or "", vs[0].get("env") or {}
        m = re.search(r"bin/release-tag-verify\.sh\s+--hotfix\s+(\"?)\$\{?([A-Za-z_][A-Za-z_0-9]*)\}?\1(\s|$)", run)
        if not m:
            bad.append("hotfix-check does not run bin/release-tag-verify.sh --hotfix with the branch name taken from a shell variable (--hotfix \"$NAME\"): %s" % run[:160])
        elif not hf_name or not mentions_input(str(env.get(m.group(2), "")), hf_name):
            bad.append("hotfix-check's variable %s is not set, in the env of that step, from the workflow_dispatch input %s: %s" % (m.group(2), hf_name, env.get(m.group(2))))
        if "${{" in run:
            bad.append("the verify step of hotfix-check has an expression in its script text (${{ }}): every value reaches it through env")
    if len([1 for n, p in uploads(hc) if p == "tag-request"]) != 1:
        bad.append("hotfix-check does not upload the directory tag-request as one artifact")
st = jobs.get("sign-tag")
if st:      # AC3
    if sorted(needs_of(st)) != ["hotfix-check"]:
        bad.append("sign-tag does not need exactly hotfix-check: %s" % needs_of(st))
    if st.get("environment") != "sign":
        bad.append("sign-tag is not in the environment sign: %s" % st.get("environment"))
    if st.get("permissions") != {"contents": "read", "id-token": "write"}:
        bad.append("sign-tag does not hold exactly contents read and id-token write: %s" % st.get("permissions"))
    ks = [s for s in steps_of(st) if re.search(r"bin/tag-sign-kms\.sh", s.get("run") or "")]
    env = ks[0].get("env") if len(ks) == 1 else None
    if "env" in st or not isinstance(env, dict) or sorted(env) != sorted(KMS_ENV) or any(not str(env[k]).strip() or "${{" in str(env[k]) for k in KMS_ENV):
        bad.append("sign-tag does not carry exactly the three KMS federation literals %s as the env of the one step that runs bin/tag-sign-kms.sh (and no job env): %s" % (KMS_ENV, env))
    if any(set(s.get("env") or {}) & set(KMS_ENV) for s in steps_of(st) if s not in ks):
        bad.append("a step of sign-tag other than the KMS step carries a KMS federation literal")
    t_ = runs_of(st)
    for needle, label in ((r"bin/tag-sign-prepare\.sh", "bin/tag-sign-prepare.sh"), (r"bin/tag-sign-kms\.sh", "bin/tag-sign-kms.sh"), (r"bin/tag-sign\.py\s+assemble", "bin/tag-sign.py assemble")):
        if not re.search(needle, t_):
            bad.append("sign-tag does not run %s" % label)
    if not (re.search(r"bin/tag-sign-prepare\.sh", t_) and t_.find("tag-sign-prepare.sh") < t_.find("tag-sign-kms.sh") < t_.find("tag-sign.py")):
        bad.append("sign-tag does not run tag-sign-prepare.sh, then tag-sign-kms.sh, then tag-sign.py assemble, in that order")
    if ("tag-request", "tag-request") not in downloads(st):
        bad.append("sign-tag does not download the artifact tag-request into tag-request/ (hotfix-check's)")
    if not uploads(st):
        bad.append("sign-tag uploads nothing: the signed tag object must reach cut")
    if re.search(r"git push|git tag\b|gh api|gh release|\bGH_TOKEN\b|\bsecrets\.|GITHUB_TOKEN|github\.token|packages", text_of(st)):
        bad.append("sign-tag pushes, tags or holds a token or a secret: it makes and signs the tag object only")
    if "with" in st:
        bad.append("sign-tag takes an input")
cu = jobs.get("cut")
if cu:
    if sorted(needs_of(cu)) != ["hotfix-check", "sign-tag"]:
        bad.append("cut does not need exactly hotfix-check and sign-tag: %s" % needs_of(cu))
    if cu.get("environment") != "agent":
        bad.append("cut is not in the environment agent: %s" % cu.get("environment"))
    if cu.get("permissions") != READ:
        bad.append("cut does not hold exactly contents read: %s" % cu.get("permissions"))
    if holds_id_token(cu) or re.search(r"AWS_|KMS|DOCKERHUB|packages|id-token|ACTIONS_ID_TOKEN", text_of(cu)):
        bad.append("cut holds a key, an identity token or a registry credential: it holds none")
    if "env" in cu:
        bad.append("cut has a job-level env")
    cs = steps_of(cu)
    toks = [s for s in cs if str(s.get("uses", "")).startswith("actions/create-github-app-token@")]
    if len(toks) != 1:
        bad.append("cut does not mint the auditor App's token with actions/create-github-app-token exactly once")
    else:
        w = toks[0].get("with") or {}
        perms = {k: v for k, v in w.items() if k.startswith("permission-")}
        if perms != {"permission-contents": "write"}:
            bad.append("the App token of cut is not for contents write alone: %s" % perms)
        if w.get("repositories") not in ("cache", "${{ github.event.repository.name }}"):
            bad.append("the App token of cut is not for this repository alone (repositories: cache): %s" % w.get("repositories"))
        if norm(w.get("app-id", "")) != norm("${{ secrets.AUDITOR_APP_ID }}") or norm(w.get("private-key", "")) != norm("${{ secrets.AUDITOR_APP_PRIVATE_KEY }}"):
            bad.append("the App token of cut is not made from the auditor App's secrets AUDITOR_APP_ID and AUDITOR_APP_PRIVATE_KEY")
        tid = toks[0].get("id")
        if not tid or not any("steps.%s.outputs.token" % tid in text_of(s) for s in cs if s is not toks[0]):
            bad.append("no step of cut uses the App token (steps.<id>.outputs.token)")
    if [s for s in cs if re.search(r"\bsecrets\.", text_of(s)) and s not in toks]:
        bad.append("a step of cut other than the token step names a secret")
    dl = downloads(cu)
    if ("tag-request", "tag-request") not in dl or len(dl) < 2:
        bad.append("cut does not download the tag request (into tag-request/) and the signed tag object")
    t_ = runs_of(cu)
    if "tag-request/tag" not in t_ or "tag-request/commit" not in t_:
        bad.append("cut does not read tag-request/tag and tag-request/commit to check the tag object against them")
    if "release_tag_signer" not in t_ or not re.search(r"verify-tag|gpg\.ssh\.allowedSignersFile|ssh-keygen\s+-Y", t_):
        bad.append("cut does not verify the tag object against .github/policy/release_tag_signer before it pushes")
    push = re.search(r"git push|gh api", t_)
    if not push:
        bad.append("cut does not push the tag (git push)")
    elif t_.find("release_tag_signer") > push.start():
        bad.append("cut pushes before it verifies the tag object against release_tag_signer")
    if re.search(r"git push[^\n]*(--force|-f\b|\+refs)|gh run|gh workflow", t_) or [l for l in t_.split("\n") if re.search(r"git push", l) and re.search(r"--delete|:refs", l) and not re.search(r"(--delete\s+\"?refs/tags/|:refs/tags/)", l)]:
        bad.append("cut force-pushes, re-runs or deletes something other than its own unreleased tag and draft release")
    # REQ-REL-018-AC12: the clone holds the full history and the requested commit before the push of a tag that names it
    co = [x for x in cs if "actions/checkout@" in str(x.get("uses"))]
    if not co or (co[0].get("with") or {}).get("fetch-depth") != "0":
        bad.append("cut: the checkout does not fetch the whole history (fetch-depth: 0)")
    pushes = [(m_.start(), m_.group(0)) for m_ in re.finditer(r"git push[^\n]*", t_)]
    final = [x for x in pushes if not re.search(r"--delete|:refs", x[1])]
    deletes = [x for x in pushes if re.search(r"--delete|:refs", x[1])]
    fpos = final[-1][0] if final else None
    fetch = [m_.start() for m_ in re.finditer(r"git fetch[^\n]*", t_) if re.search(r"commit", m_.group(0).split(" #")[0])]
    if fpos is not None and not [x for x in fetch if x < fpos]:
        bad.append("cut does not fetch the commit of tag-request/commit (git fetch with that commit) before it pushes the tag")
    # REQ-REL-018-AC13: a stale remote tag and a draft release of it are deleted first, each only when it is there, never a published release
    lsr = [m_.start() for m_ in re.finditer(r"git ls-remote[^\n]*--tags", t_)]
    if not deletes or not lsr or not [x for x in lsr if x < min(y[0] for y in deletes)] or (fpos is not None and max(y[0] for y in deletes) > fpos):
        bad.append("cut does not delete a stale remote tag before the push, only when git ls-remote --tags shows it")
    gl = re.search(r"gh release list[^\n]*--json[^\n]*tagName[^\n]*isDraft|gh release list[^\n]*--json[^\n]*isDraft[^\n]*tagName", t_)
    gd = [m_.start() for m_ in re.finditer(r"gh release delete", t_)]
    if not gl or not gd or not (gl.start() < min(gd)) or (fpos is not None and max(gd) > fpos):
        bad.append("cut does not delete a draft release of the tag before the push, only when gh release list --json tagName,isDraft shows a draft (never a published release)")
    for x in cs:
        r_ = x.get("run") or ""
        if re.search(r"git push|gh release delete", r_) and norm((x.get("env") or {}).get("GH_TOKEN", "")) != norm("${{ steps.%s.outputs.token }}" % (toks[0].get("id") if len(toks) == 1 else "app-token")):
            bad.append("cut: a step that pushes or deletes does not hold the App token (GH_TOKEN from steps.<id>.outputs.token) alone")
mg = jobs.get("merge")
if mg:      # REQ-REL-018-AC10: one step chooses, by [ -n "$HOTFIX" ] (verify's output), between the hotfix script and the two release-merge.sh calls
    hs = [s for s in steps_of(mg) if re.search(r"bin/release-merge-hotfix\.sh", s.get("run") or "")]
    if len(hs) != 1:
        bad.append("merge does not run bin/release-merge-hotfix.sh in exactly one step")
    else:
        run = hs[0].get("run") or ""
        m = re.search(r"\n\s*if\s+(.*?);\s*then\n(.*?)\n\s*else\n(.*?)\n\s*fi\b", run, re.S)
        if not m:
            bad.append("merge: the step does not choose with if <test>; then <hotfix script> else <release path> fi")
        else:
            cond, then_, else_ = m.groups()
            if not re.fullmatch(r"\[\s+-n\s+\"\$\{?HOTFIX\}?\"\s+\]", cond.strip()):
                bad.append("merge: the condition is not [ -n \"$HOTFIX\" ] (verify's hotfix output decides): %s" % cond.strip())
            if not re.search(r"bin/release-merge-hotfix\.sh\s+\"?\$\{?COMMIT\}?\"?(\s|$)", then_) or "bin/release-merge.sh" in then_:
                bad.append("merge: the then-branch does not run exactly bin/release-merge-hotfix.sh \"$COMMIT\" (the tagged commit from env)")
            if "release-merge-hotfix" in else_ or len(re.findall(r"bin/release-merge\.sh", else_)) != 2:
                bad.append("merge: the else-branch is not the release path (bin/release-merge.sh main, then develop) alone")
        if not re.search(r"github\.sha|needs\.verify\.outputs", str((hs[0].get("env") or {}).get("COMMIT", ""))):
            bad.append("merge: COMMIT in the env of the merge step is not the tagged commit")
        if norm((hs[0].get("env") or {}).get("HOTFIX", "")) != norm("${{ needs.verify.outputs.hotfix }}"):
            bad.append("merge: HOTFIX in the env of the merge step is not needs.verify.outputs.hotfix: %s" % (hs[0].get("env") or {}).get("HOTFIX"))
        if re.search(r"for-each-ref|points-at|origin/hotfix", run):
            bad.append("merge reads branch tips (for-each-ref, points-at or origin/hotfix) to decide: only verify's hotfix output decides")
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
# case NAME want WORD EDIT   (want ok|bad; WORD: text the refusal must contain; EDIT: python on the parsed workflow d, empty = the real file)
# The cases are collected and judged together by one python process (runner.py), which parses the real file once and judges a mutated deep copy per case: a process per case took minutes.
# The checks of the real tree's scripts and of the version comments read files the mutated copies do not carry, so they run on the real file only (and in a tree made for them: tree_case, raw_case).
ncase=0; mkdir -p "$work/cases"
case_() {
  ncase=$((ncase + 1))
  printf '%s' "$1" > "$work/cases/$ncase.name"; printf '%s' "$2" > "$work/cases/$ncase.want"; printf '%s' "$3" > "$work/cases/$ncase.word"; printf '%s' "$4" > "$work/cases/$ncase.edit"
}
cat > "$work/runner.py" <<'PY'
import contextlib, copy, glob, io, os, sys, yaml
root, work = sys.argv[1], sys.argv[2]
code = compile(open(os.path.join(work, "judge.py")).read(), "judge.py", "exec")
real = os.path.join(root, ".github/workflows/release.yml")
base = yaml.load(open(real), Loader=yaml.BaseLoader)
def hit(xs):   # a comprehension that matched nothing is a mutation that did not apply, never a silent pass
    xs = list(xs); assert xs, "the mutation matched nothing"; return xs
def _runs(j): return [s for s in d["jobs"][j]["steps"] if "run" in s]
def drop_lines(j, needle):    # remove every line holding needle from the run texts of a job
    for s in hit(s for s in _runs(j) if needle in s["run"]):
        s["run"] = "\n".join(l for l in s["run"].split("\n") if needle not in l) + "\n"
def to_end(j, needle):        # the lines holding needle go to the end of their step, and the steps holding it to the end of the job
    for s in hit(s for s in _runs(j) if needle in s["run"]):
        ls = s["run"].split("\n"); s["run"] = "\n".join([l for l in ls if needle not in l] + [l for l in ls if needle in l]) + "\n"
    st = d["jobs"][j]["steps"]; d["jobs"][j]["steps"] = [s for s in st if needle not in s.get("run", "")] + [s for s in st if needle in s.get("run", "")]
def sub_run(j, old, new):     # replace text in every run of a job (the mutation must match)
    for s in hit(s for s in _runs(j) if old in s["run"]):
        s["run"] = s["run"].replace(old, new)
passed = failed = 0
for names in sorted(glob.glob(os.path.join(work, "cases", "*.name")), key=lambda p: int(os.path.basename(p).split(".")[0])):
    stem = names[:-5]
    name, want, word, edit = (open(stem + e).read() for e in (".name", ".want", ".word", ".edit"))
    d = copy.deepcopy(base)
    if edit:
        try:
            exec(edit, {"d": d, "hit": hit, "drop_lines": drop_lines, "to_end": to_end, "sub_run": sub_run, "re": __import__("re")})
        except Exception as e:
            failed += 1; print("FAIL %s (the mutation did not apply: %s)" % (name, e)); continue
    flag = "1" if name == "real" else "0"      # the cross-file, script and comment checks read the real tree: once, on the real file
    os.environ.update(RELEASE_WF_CALLERS=flag, RELEASE_WF_SCRIPTS=flag, RELEASE_WF_RAW=flag)
    sys.argv = ["judge.py", real if name == "real" else os.path.join(work, name + ".yml"), root]
    out, rc = io.StringIO(), 0
    with contextlib.redirect_stdout(out):
        try:
            exec(code, {"__name__": "__main__", "DOC": d})
        except SystemExit as e:
            rc = e.code or 0
    out = out.getvalue().strip()
    if want == "ok":
        ok = rc == 0
        print(("PASS %s -> ok" % name) if ok else "FAIL %s -> %s" % (name, out))
    else:
        ok = rc == 1 and word in out
        print(("PASS %s -> refused (%s)" % (name, word)) if ok else "FAIL %s -> rc=%s, wanted a refusal containing '%s': %s" % (name, rc, word, out[:400]))
    passed, failed = passed + ok, failed + (not ok)
open(os.path.join(work, "counts"), "w").write("%d %d\n" % (passed, failed))
PY
# tree_case NAME WORD FILE PYEDIT: judge the real release.yml in a scratch tree (workflows, policy files, the scripts the judge reads) whose FILE (a path under the tree) is edited
# by PYEDIT: python on the text t of the file (for .json also on the parsed object o, which is dumped back)
tree_case() {
  local t="$work/tree-$1"; rm -rf "$t"; mkdir -p "$t/.github/workflows" "$t/.github/policy" "$t/bin"
  cp "$root"/.github/workflows/*.y*ml "$t/.github/workflows/"; cp "$root"/.github/policy/id-token-jobs.json "$root"/.github/policy/scanners.json "$t/.github/policy/"
  cp "$root"/bin/check-phase.sh "$root"/bin/release-tag-verify.sh "$root"/bin/release-candidate-compare.sh "$root"/bin/release-merge.sh "$t/bin/" 2> /dev/null || true
  python3 - "$t/$3" "$4" <<'PY' || { failn=$((failn+1)); echo "FAIL $1 (the mutation did not apply)"; return 0; }
import json, sys
p, edit = sys.argv[1], sys.argv[2]
t = open(p).read()
o = json.loads(t) if p.endswith(".json") else None
def hit(xs):
    xs = list(xs); assert xs, "the mutation matched nothing"; return xs
exec(edit)
open(p, "w").write(json.dumps(o, indent=1) if o is not None else t)
PY
  local out rc=0
  out=$(RELEASE_WF_CALLERS=1 RELEASE_WF_SCRIPTS=1 RELEASE_WF_RAW=1 python3 "$work/judge.py" "$t/.github/workflows/release.yml" "$t" 2>&1) || rc=$?
  if [ "$rc" = 1 ] && grep -Fq -- "$2" <<< "$out"; then pass=$((pass+1)); echo "PASS $1 -> refused ($2)"
  else failn=$((failn+1)); echo "FAIL $1 -> rc=$rc, wanted a refusal containing '$2': ${out:0:400}"; fi
}
J='d["jobs"]'
case_ real ok "" ""

# ---- REQ-REL-017-AC1: the triggers and the workflow level ----
case_ no-workflow-call        bad "no workflow_call trigger" "d['on'].pop('workflow_call')"
case_ mode-input-gone         bad "exactly one input, mode" "d['on']['workflow_call']['inputs'].pop('mode')"
case_ second-input            bad "exactly one input, mode" "d['on']['workflow_call']['inputs']['hostile'] = {'type': 'boolean'}"
case_ mode-not-string         bad "exactly one input, mode" "d['on']['workflow_call']['inputs']['mode']['type'] = 'boolean'"
case_ mode-default-snapshot   bad "exactly one input, mode" "d['on']['workflow_call']['inputs']['mode']['default'] = 'snapshot'"
case_ workflow-call-secrets   bad "declares secrets" "d['on']['workflow_call']['secrets'] = {'K': {'required': 'true'}}"
case_ branch-push             bad "not exactly tags: [v*.*.*]" "d['on']['push']['branches'] = ['main']"
case_ release-branch-push     bad "not exactly tags: [v*.*.*]" "d['on']['push']['branches'] = ['release/*']"
case_ branches-ignore         bad "not exactly tags: [v*.*.*]" "d['on']['push']['branches-ignore'] = ['x']"
case_ paths-filter            bad "not exactly tags: [v*.*.*]" "d['on']['push']['paths'] = ['VERSION']"
case_ tag-pattern-wider       bad "not exactly tags: [v*.*.*]" "d['on']['push']['tags'] = ['v*']"
case_ tag-pattern-extra       bad "not exactly tags: [v*.*.*]" "d['on']['push']['tags'] = ['v*.*.*', '!v*-g*', 'x*']"
case_ exclusion-back          bad "not exactly tags: [v*.*.*]" "d['on']['push']['tags'] = ['v*.*.*', '!v*-g*']"
case_ exclusion-before-positive bad "not exactly tags: [v*.*.*]" "d['on']['push']['tags'] = ['!v*-g*', 'v*.*.*']"
case_ exclusion-altered       bad "not exactly tags: [v*.*.*]" "d['on']['push']['tags'] = ['v*.*.*', '!v*-gx*']"
case_ exclusion-only          bad "not exactly tags: [v*.*.*]" "d['on']['push']['tags'] = ['!v*-g*']"
case_ no-push-trigger         bad "not exactly tags: [v*.*.*]" "d['on'].pop('push')"
case_ schedule-trigger        bad "has the trigger schedule" "d['on']['schedule'] = [{'cron': '47 9 * * *'}]"
case_ no-dispatch-trigger     bad "no workflow_dispatch trigger" "d['on'].pop('workflow_dispatch')"
case_ dispatch-no-input       bad "exactly one input, the branch name" "d['on']['workflow_dispatch'] = {}"
case_ dispatch-two-inputs     bad "exactly one input, the branch name" "d['on']['workflow_dispatch']['inputs']['dry-run'] = {'type': 'boolean'}"
case_ dispatch-input-choice   bad "not a required free-text string" "hit(v.__setitem__('options', ['hotfix/a']) for v in d['on']['workflow_dispatch']['inputs'].values())"
case_ dispatch-input-optional bad "not a required free-text string" "hit(v.__setitem__('required', 'false') for v in d['on']['workflow_dispatch']['inputs'].values())"
case_ dispatch-input-boolean  bad "not a required free-text string" "hit(v.__setitem__('type', 'boolean') for v in d['on']['workflow_dispatch']['inputs'].values())"
case_ pull-request-trigger    bad "has the trigger pull_request" "d['on']['pull_request'] = {}"
case_ dry-run-in-an-if        bad "still names a dry run" "$J['live-test-release']['if'] = $J['live-test-release']['if'] + ' && !inputs.dry-run'"
case_ branch-condition        bad "condition on a branch push, a dispatch or the schedule" "$J['merge']['if'] = $J['merge']['if'] + \" && github.ref != 'refs/heads/main'\""
case_ workflow-permissions-read bad "workflow-level permissions are not empty" "d['permissions'] = {'contents': 'read'}"
case_ workflow-permissions-gone bad "workflow-level permissions are not empty" "d.pop('permissions')"
case_ workflow-env            bad "workflow-level env" "d['env'] = {'X': 'y'}"
case_ workflow-defaults       bad "workflow-level defaults" "d['defaults'] = {'run': {'shell': 'bash'}}"

# ---- REQ-REL-017-AC2, AC11: the job set and the graph ----
for jn in hotfix-check sign-tag cut verify build-apk build-assemble sign rebuild-apk rebuild-assemble check-govulncheck check sign-check hostile-verify hostile-verdict compare scan release-verify release merge live-test-release release-failed; do
  case_ "job-$jn-gone"        bad "has no job $jn" "$J.pop('$jn')"
done
for gone in decide patch-notes patch-failed sign-rebuild release-compare persona-uat-rc persona-uat-compliance; do
  case_ "removed-job-$gone"   bad "still has the removed job $gone" "$J['$gone'] = {'runs-on': 'ubuntu-24.04', 'permissions': {'contents': 'read'}, 'steps': []}"
done
for old in rapk rapk-arm check-arm64 govulncheck-build apk assemble freeze rebuild build; do
  case_ "stage-era-job-$old"  bad "stage-era job $old" "$J['$old'] = {'runs-on': 'ubuntu-24.04', 'steps': []}"
done
case_ unlisted-job            bad "is not one of the jobs of REQ-REL-017-AC2" "$J['extra'] = {'runs-on': 'ubuntu-24.04', 'permissions': {'contents': 'read'}, 'steps': []}"
case_ persona-uat-job-here    bad "is not one of the jobs of REQ-REL-017-AC2" "$J['persona-uat'] = {'runs-on': 'ubuntu-24.04', 'permissions': {'contents': 'read'}, 'steps': []}"
case_ calls-another-workflow  bad "release.yml calls no workflow file" "$J['hostile-extra'] = {'uses': './.github/workflows/persona-uat.yml', 'permissions': {'contents': 'read'}}"
case_ verify-not-first        bad "verify is not the first job of the file" "v = $J.pop('verify'); $J['verify'] = v"
case_ verify-needs-something  bad "job verify needs" "$J['verify']['needs'] = 'build-apk'"
for jn in build-assemble sign rebuild-assemble rebuild-apk; do
  case_ "needs-$jn-widened"   bad "job $jn needs" "$J['$jn']['needs'] = ['verify', 'check']"
  case_ "needs-$jn-dropped"   bad "job $jn needs" "$J['$jn'].pop('needs')"
done
case_ sign-needs-rebuild      bad "job sign needs" "$J['sign']['needs'] = ['build-assemble', 'rebuild-assemble']"
case_ build-apk-needs-verify  bad "job build-apk needs" "$J['build-apk']['needs'] = 'verify'"
case_ build-apk-needs-sign    bad "job build-apk needs" "$J['build-apk']['needs'] = 'check'"
case_ sign-without-verify     bad "job sign needs" "$J['sign']['needs'] = ['build-assemble']"
case_ sign-only-verify        bad "job sign needs" "$J['sign']['needs'] = ['verify']"
case_ sign-without-compare    bad "sign must need compare" "$J['sign']['needs'] = ['build-assemble', 'verify']"
case_ sign-compare-only       bad "job sign needs" "$J['sign']['needs'] = ['compare']"
case_ sign-compare-extra      bad "job sign needs" "$J['sign']['needs'] = ['build-assemble', 'verify', 'compare', 'check']"
case_ compare-needs-sign-cycle bad "needs cycle" "$J['compare']['needs'] = ['verify', 'build-assemble', 'sign']"
case_ sign-check-download-root bad "sign-check must download witness-check-ubuntu-24.04 into exactly rec-check/ubuntu-24.04/witness-scanners" "hit(s['with'].__setitem__('path', 'rec-check/ubuntu-24.04') for s in $J['sign-check']['steps'] if (s.get('with') or {}).get('name') == 'witness-check-ubuntu-24.04')"
case_ sign-check-record-dir-root bad "sign-check does not sign exactly the one record" "hit(s.__setitem__('run', s['run'].replace('--record-dir rec-check/ubuntu-24.04/witness-scanners', '--record-dir rec-check/ubuntu-24.04')) for s in $J['sign-check']['steps'] if 'sign-records' in (s.get('run') or ''))"
case_ sign-check-no-check     bad "job sign-check needs" "$J['sign-check']['needs'] = ['build-assemble', 'sign']"
case_ sign-check-needs-rebuild bad "job sign-check needs" "$J['sign-check']['needs'] = ['build-assemble', 'check', 'sign', 'rebuild-assemble']"
case_ check-not-after-govulncheck bad "job check must need at least" "$J['check']['needs'] = ['build-assemble']"
case_ govulncheck-not-after-verify bad "does not need verify, directly or through" "$J['check-govulncheck'].pop('needs')"
case_ hostile-verify-not-after-verify bad "does not need verify, directly or through" "$J['hostile-verify'].pop('needs')"
case_ live-test-not-after-verify bad "does not need verify, directly or through" "$J['live-test-release'].pop('needs')"
case_ rebuild-apk-needs-sign  bad "job rebuild-apk needs" "$J['rebuild-apk']['needs'] = ['build-assemble', 'sign']"
for jn in sign rebuild-apk check release verify compare; do
  case_ "$jn-continue-on-error" bad "chain job $jn carries continue-on-error" "$J['$jn']['continue-on-error'] = 'true'"
  case_ "$jn-secrets"         bad "chain job $jn carries secrets" "$J['$jn']['secrets'] = 'inherit'"
  case_ "$jn-container"       bad "chain job $jn carries container" "$J['$jn']['container'] = 'alpine'"
done
case_ sign-self-hosted        bad "does not run on a GitHub-hosted" "$J['sign']['runs-on'] = 'self-hosted'"
case_ release-no-permissions  bad "release declares no permissions of its own" "$J['release'].pop('permissions')"
case_ unpinned-action         bad "not pinned by a full digest" "$J['compare']['steps'][0]['uses'] = 'actions/checkout@v4'"
# the gate G, the guard S, the Check and Rebuild conditions
case_ gate-gone               bad "gate G" "$J['build-apk'].pop('if')"
case_ gate-without-snapshot   bad "gate G" "$J['build-apk']['if'] = \"\${{ startsWith(github.ref, 'refs/tags/v') }}\""
case_ gate-without-tag        bad "gate G" "$J['build-apk']['if'] = \"\${{ inputs.mode == 'snapshot' || github.event_name == 'push' }}\""
case_ gate-waits-for-verify   bad "gate G" "$J['build-apk']['if'] = \"\${{ !cancelled() && (inputs.mode == 'snapshot' || needs.verify.result == 'success') && startsWith(github.ref, 'refs/tags/v') }}\""
case_ gate-keeps-dry-run      bad "dry run" "$J['build-apk']['if'] = $J['build-apk']['if'] + ' || inputs.dry-run == true'"
case_ gate-keeps-branch-push  bad "condition on a branch push" "$J['build-apk']['if'] = $J['build-apk']['if'] + \" || startsWith(github.ref, 'refs/heads/release/')\""
for jn in sign sign-check release; do
  case_ "guard-$jn-gone"           bad "guard S: $jn" "$J['$jn'].pop('if')"
  case_ "guard-$jn-no-snapshot"    bad "guard S: $jn" "$J['$jn']['if'] = \"\${{ github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v') && startsWith(github.workflow_ref, format('{0}/.github/workflows/release.yml@', github.repository)) }}\""
  case_ "guard-$jn-no-push"        bad "guard S: $jn" "$J['$jn']['if'] = \"\${{ inputs.mode != 'snapshot' && startsWith(github.ref, 'refs/tags/v') && startsWith(github.workflow_ref, format('{0}/.github/workflows/release.yml@', github.repository)) }}\""
  case_ "guard-$jn-no-tag"         bad "guard S: $jn" "$J['$jn']['if'] = \"\${{ inputs.mode != 'snapshot' && github.event_name == 'push' && startsWith(github.workflow_ref, format('{0}/.github/workflows/release.yml@', github.repository)) }}\""
  case_ "guard-$jn-no-workflow-ref" bad "guard S: $jn" "$J['$jn']['if'] = \"\${{ inputs.mode != 'snapshot' && github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v') }}\""
  case_ "guard-$jn-always"         bad "guard S: $jn" "$J['$jn']['if'] = 'always()'"
done
# the guard S alone is the if of release; a tag-name rule added to any sign job or to release, or to a step of release, is refused
for jn in sign sign-check; do
  case_ "guard-$jn-with-candidate-rule" bad "guard S: $jn" "$J['$jn']['if'] = $J['$jn']['if'] + \" && !contains(github.ref_name, '-')\""
done
case_ guard-release-with-candidate-rule bad "guard S: release" "$J['release']['if'] = $J['sign']['if'] + \" && !contains(github.ref_name, '-')\""
case_ guard-release-candidate-rule-first bad "guard S: release" "$J['release']['if'] = \"\${{ !contains(github.ref_name, '-') && \" + $J['sign']['if'].replace('\${{ ', '', 1)"
case_ guard-release-candidate-rule-on-step bad "candidate rule: a step of release" "$J['release']['steps'][-1]['if'] = \"\${{ !contains(github.ref_name, '-') }}\""
case_ verify-guard-gone       bad "verify does not carry inputs.mode != 'snapshot'" "$J['verify'].pop('if')"
case_ verify-guard-always     bad "verify does not carry inputs.mode != 'snapshot'" "$J['verify']['if'] = 'always()'"
case_ check-no-snapshot-guard bad "Check job check does not carry" "$J['check'].pop('if')"
case_ govulncheck-no-guard    bad "Check job check-govulncheck does not carry" "$J['check-govulncheck'].pop('if')"
case_ check-guard-is-S        bad "Check job check does not carry" "$J['check']['if'] = $J['sign']['if']"
case_ govulncheck-branch-guard bad "Check job check-govulncheck does not carry" "$J['check-govulncheck']['if'] = \"\${{ inputs.mode != 'snapshot' && github.event_name == 'push' }}\""
for jn in rebuild-apk rebuild-assemble; do
  case_ "$jn-no-if"           bad "$jn does not run only in snapshot mode" "$J['$jn'].pop('if')"
  case_ "$jn-release-mode"    bad "$jn does not run only in snapshot mode" "$J['$jn']['if'] = \"\${{ inputs.mode != 'snapshot' }}\""
  case_ "$jn-always"          bad "$jn does not run only in snapshot mode" "$J['$jn']['if'] = \"\${{ always() }}\""
done
case_ build-assemble-has-if   bad "build-assemble carries an if" "$J['build-assemble']['if'] = \"\${{ github.event_name == 'push' }}\""
# verify holds exactly contents, checks and packages read and nothing else
case_ verify-id-token         bad "verify does not hold exactly contents read, checks read and packages read" "$J['verify']['permissions']['id-token'] = 'write'"
case_ verify-packages-write   bad "verify does not hold exactly contents read, checks read and packages read" "$J['verify']['permissions']['packages'] = 'write'"
case_ verify-contents-write   bad "verify does not hold exactly contents read, checks read and packages read" "$J['verify']['permissions']['contents'] = 'write'"
case_ verify-no-checks        bad "verify does not hold exactly contents read, checks read and packages read" "$J['verify']['permissions'].pop('checks')"
case_ verify-no-packages      bad "verify does not hold exactly contents read, checks read and packages read" "$J['verify']['permissions'].pop('packages')"
case_ verify-extra-permission bad "verify does not hold exactly contents read, checks read and packages read" "$J['verify']['permissions']['actions'] = 'read'"
case_ verify-no-permissions   bad "verify does not hold exactly contents read, checks read and packages read" "$J['verify'].pop('permissions')"
case_ verify-environment      bad "verify is in an environment or holds an identity token" "$J['verify']['environment'] = 'agent'"
case_ verify-environment-sign bad "verify is in an environment or holds an identity token" "$J['verify']['environment'] = 'sign'"
case_ verify-secret           bad "verify names a secret" "$J['verify']['steps'][1].setdefault('env', {})['K'] = \"\${{ secrets.AUDITOR_APP_PRIVATE_KEY }}\""
case_ verify-gh-token-secret  bad "verify names a secret" "$J['verify']['steps'][1].setdefault('env', {})['GH_TOKEN'] = \"\${{ secrets.GH_PAT }}\""
case_ verify-app-token        bad "verify's GH_TOKEN is not the run's own github.token" "$J['verify']['steps'][1].setdefault('env', {})['GH_TOKEN'] = \"\${{ steps.app-token.outputs.token }}\""
case_ verify-checkout-shallow bad "verify: the first step is not the checkout" "$J['verify']['steps'][0]['with'].pop('fetch-depth')"
case_ verify-checkout-keeps-credentials bad "verify: the first step is not the checkout" "$J['verify']['steps'][0]['with']['persist-credentials'] = 'true'"
case_ verify-no-script        bad "verify does not run bin/release-tag-verify.sh in exactly one step" "$J['verify']['steps'] = [s for s in $J['verify']['steps'] if 'release-tag-verify' not in (s.get('run') or '')]"
case_ verify-no-candidate-upload bad "verify does not upload candidate.json" "$J['verify']['steps'] = [s for s in $J['verify']['steps'] if 'upload-artifact' not in str(s.get('uses'))]"
# no other job of the tag path holds the environment sign or the identity token
for jn in verify compare check-govulncheck check release-verify release merge release-failed build-apk build-assemble; do
  case_ "$jn-environment-sign"  bad "job $jn is in the environment sign" "$J['$jn']['environment'] = 'sign'"
done
for jn in verify compare check merge release-failed build-assemble; do
  case_ "$jn-holds-id-token"   bad "the jobs holding id-token are" "$J['$jn']['permissions']['id-token'] = 'write'"
done
case_ sign-check-no-id-token  bad "does not hold exactly contents read and id-token write" "$J['sign-check']['permissions'].pop('id-token')"

# ---- REQ-REL-017-AC10: compare, release-verify, release ----
case_ compare-needs-no-verify bad "job compare needs" "$J['compare']['needs'] = ['build-assemble']"
case_ compare-needs-no-build  bad "job compare needs" "$J['compare']['needs'] = ['verify']"
case_ compare-needs-sign      bad "job compare needs" "$J['compare']['needs'] = ['verify', 'build-assemble', 'sign']"
case_ compare-contents-write  bad "compare does not hold exactly contents read" "$J['compare']['permissions']['contents'] = 'write'"
case_ compare-packages-read   bad "compare does not hold exactly contents read" "$J['compare']['permissions']['packages'] = 'read'"
case_ compare-secret          bad "compare names a secret, a token or an environment" "$J['compare']['steps'][-1].setdefault('env', {})['K'] = \"\${{ secrets.X }}\""
case_ compare-github-token    bad "compare names a secret, a token or an environment" "$J['compare']['steps'][-1].setdefault('env', {})['GH_TOKEN'] = \"\${{ github.token }}\""
case_ compare-environment     bad "compare names a secret, a token or an environment" "$J['compare']['environment'] = 'agent'"
case_ compare-no-candidate-download bad "compare does not download the artifact verify uploaded" "$J['compare']['steps'] = [s for s in $J['compare']['steps'] if (s.get('with') or {}).get('name') != 'candidate']"
case_ compare-other-artifact  bad "compare does not download the artifact verify uploaded" "hit(s['with'].__setitem__('name', 'candidate-old') for s in $J['compare']['steps'] if (s.get('with') or {}).get('name') == 'candidate')"
case_ compare-no-script       bad "compare does not run bin/release-candidate-compare.sh" "$J['compare']['steps'] = [s for s in $J['compare']['steps'] if 'release-candidate-compare' not in (s.get('run') or '')]"
case_ compare-wrong-order     bad "compare does not run bin/release-candidate-compare.sh" "hit(s.__setitem__('run', 'bash bin/release-candidate-compare.sh witness-build/digests.json candidate.json') for s in $J['compare']['steps'] if 'release-candidate-compare' in (s.get('run') or ''))"
case_ compare-no-digests      bad "compare does not run bin/release-candidate-compare.sh" "hit(s.__setitem__('run', 'bash bin/release-candidate-compare.sh candidate.json candidate.json') for s in $J['compare']['steps'] if 'release-candidate-compare' in (s.get('run') or ''))"
case_ release-verify-needs-no-compare bad "job release-verify needs" "$J['release-verify']['needs'] = ['sign', 'sign-check']"
case_ release-verify-needs-no-sign bad "job release-verify needs" "$J['release-verify']['needs'] = ['compare', 'sign-check']"
case_ release-verify-needs-no-sign-check bad "job release-verify needs" "$J['release-verify']['needs'] = ['compare', 'sign']"
case_ release-verify-needs-rebuild bad "job release-verify needs" "$J['release-verify']['needs'] = ['compare', 'sign', 'sign-check', 'rebuild-assemble']"
case_ release-verify-rebuild-record bad "release-verify still names a Rebuild record" "$J['release-verify']['steps'].append({'uses': 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333', 'with': {'name': 'signed-witness-rebuild', 'path': 'witness-rebuild'}})"
case_ release-verify-apk-compare bad "release-verify still names a Rebuild record" "$J['release-verify']['steps'].append({'uses': 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333', 'with': {'name': 'apk-compare', 'path': 'apk-compare'}})"
case_ release-verify-rapk     bad "release-verify still names a Rebuild record" "$J['release-verify']['steps'].append({'uses': 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333', 'with': {'name': 'signed-witness-rapk-ubuntu-24.04', 'path': 'witness-rapk'}})"
case_ release-apk-compare     bad "release still names a Rebuild record" "$J['release']['steps'].append({'uses': 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333', 'with': {'name': 'apk-compare', 'path': 'apk-compare'}})"
case_ release-rebuild-record  bad "release still names a Rebuild record" "$J['release']['steps'].append({'uses': 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333', 'with': {'name': 'signed-witness-rebuild', 'path': 'witness-rebuild'}})"
case_ release-no-verify       bad "job release needs" "$J['release']['needs'] = ['compare', 'release-verify', 'hostile-verdict']"
case_ release-no-compare      bad "job release needs" "$J['release']['needs'] = ['verify', 'release-verify', 'hostile-verdict']"
case_ release-no-release-verify bad "job release needs" "$J['release']['needs'] = ['verify', 'compare', 'hostile-verdict']"
case_ release-no-hostile-verdict bad "job release needs" "$J['release']['needs'] = ['verify', 'compare', 'release-verify']"
case_ release-needs-merge     bad "job release needs" "$J['release']['needs'] = ['verify', 'compare', 'release-verify', 'hostile-verdict', 'merge']"

# ---- REQ-REL-017-AC12: Check on a tag, sign-check, release-verify ----
case_ check-matrix-back       bad "check is not ONE job on the amd64 runner" "$J['check']['strategy'] = {'matrix': {'runner': ['ubuntu-24.04', 'ubuntu-24.04-arm']}}; $J['check']['runs-on'] = \"\${{ matrix.runner }}\""
case_ check-arm-runner        bad "check is not ONE job on the amd64 runner" "$J['check']['runs-on'] = 'ubuntu-24.04-arm'"
case_ check-matrix-one-runner bad "check is not ONE job on the amd64 runner" "$J['check']['strategy'] = {'matrix': {'runner': ['ubuntu-24.04']}}"
case_ check-id-token          bad "check does not hold exactly contents read" "$J['check']['permissions']['id-token'] = 'write'"
case_ check-environment       bad "check carries environment" "$J['check']['environment'] = 'agent'"
case_ check-env               bad "check carries env" "$J['check']['env'] = {'X': 'y'}"
case_ check-outputs-record    bad "check has job outputs" "$J['check']['outputs'] = {'records': \"\${{ steps.w.outputs.records }}\"}"
case_ check-acceptance-step   bad "check does not have exactly one witnessed step, scanners" "$J['check']['steps'].append({'name': 'acceptance under Witness', 'run': 'bash bin/witnessed-local.sh acceptance bin/check-phase.sh acceptance'})"
case_ check-runtime-step      bad "check does not have exactly one witnessed step, scanners" "$J['check']['steps'].append({'name': 'runtime under Witness', 'run': 'bash bin/witnessed-local.sh runtime bin/check-phase.sh runtime'})"
case_ check-no-scanners-step  bad "check does not have exactly one witnessed step, scanners" "$J['check']['steps'] = [s for s in $J['check']['steps'] if 'witnessed-local.sh scanners' not in (s.get('run') or '')]"
case_ check-scanners-twice    bad "check does not have exactly one witnessed step, scanners" "$J['check']['steps'].append({'name': 'again', 'run': 'bash bin/witnessed-local.sh scanners bin/check-phase.sh scanners'})"
case_ check-scanners-runs-scan bad "runs more than the govulncheck check" "hit(s.__setitem__('run', s['run'] + ' && bash bin/check-scan.sh') for s in $J['check']['steps'] if 'witnessed-local.sh scanners' in (s.get('run') or ''))"
case_ check-scanners-runs-guide bad "runs more than the govulncheck check" "hit(s.__setitem__('run', s['run'] + ' && bash bin/check-guide.sh') for s in $J['check']['steps'] if 'witnessed-local.sh scanners' in (s.get('run') or ''))"
case_ check-installs-grype    bad "check does not install, in this order, only witness and go" "$J['check']['steps'].insert(2, {'name': 'install grype', 'run': 'bash bin/install-scanner.sh grype'})"
case_ check-installs-osv      bad "check does not install, in this order, only witness and go" "$J['check']['steps'].insert(2, {'name': 'install osv', 'run': 'bash bin/install-scanner.sh osv-scanner'})"
case_ check-no-go             bad "check does not install, in this order, only witness and go" "$J['check']['steps'] = [s for s in $J['check']['steps'] if 'install-scanner.sh go' not in (s.get('run') or '')]"
case_ check-arm64-script      bad "check names an arm64 script" "$J['check']['steps'].append({'run': 'bash bin/check-phase-arm64.sh scanners'})"
case_ check-images-download   bad "check downloads the images artifact" "$J['check']['steps'].append({'uses': 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333', 'with': {'name': 'images', 'path': 'images'}})"
case_ check-no-record-upload  bad "check does not upload exactly witness-check-ubuntu-24.04" "$J['check']['steps'] = [s for s in $J['check']['steps'] if (s.get('with') or {}).get('name') != 'check-records-ubuntu-24.04']"
case_ check-arm-record-upload bad "check does not upload exactly witness-check-ubuntu-24.04" "$J['check']['steps'].append({'uses': 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9', 'with': {'name': 'check-records-ubuntu-24.04-arm', 'path': 'x'}})"
case_ check-matrix-named-upload bad "check does not upload exactly witness-check-ubuntu-24.04" "hit(s['with'].__setitem__('name', 'witness-check-\${{ matrix.runner }}') for s in $J['check']['steps'] if (s.get('with') or {}).get('name') == 'witness-check-ubuntu-24.04')"
case_ govulncheck-matrix      bad "check-govulncheck is not one job" "$J['check-govulncheck']['strategy'] = {'matrix': {'r': ['a']}}"
case_ govulncheck-arm         bad "check-govulncheck is not one job" "$J['check-govulncheck']['runs-on'] = 'ubuntu-24.04-arm'"
case_ govulncheck-id-token    bad "check-govulncheck is not one job" "$J['check-govulncheck']['permissions']['id-token'] = 'write'"
case_ govulncheck-steps       bad "check-govulncheck steps are not" "$J['check-govulncheck']['steps'].pop(3)"
case_ sign-check-arm-download bad "sign-check names the arm64 runner's Check records" "$J['sign-check']['steps'].insert(1, {'uses': 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333', 'with': {'name': 'witness-check-ubuntu-24.04-arm', 'path': 'rec-check/ubuntu-24.04-arm'}})"
case_ sign-check-two-records  bad "sign-check does not sign exactly the one record" "hit(s.__setitem__('run', s['run'] + ' --record-dir rec-check/ubuntu-24.04/witness-acceptance') for s in $J['sign-check']['steps'] if 'sign-records' in (s.get('run') or ''))"
case_ sign-check-other-record bad "sign-check does not sign exactly the one record" "hit(s.__setitem__('run', s['run'].replace('witness-scanners', 'witness-runtime')) for s in $J['sign-check']['steps'] if 'sign-records' in (s.get('run') or ''))"
case_ sign-check-two-lists    bad "sign-check does not pass exactly one --expect-digests list" "hit(s.__setitem__('run', s['run'] + ' --expect-digests rec-digests/other/check-records.json') for s in $J['sign-check']['steps'] if 'sign-records' in (s.get('run') or ''))"
case_ sign-check-two-signings bad "sign-check does not run bin/witness-sign-staged.sh exactly once" "$J['sign-check']['steps'].append({'run': 'bash bin/witness-sign-staged.sh staged/x signed/x'})"
case_ sign-check-no-signing   bad "sign-check does not run bin/witness-sign-staged.sh exactly once" "$J['sign-check']['steps'] = [s for s in $J['sign-check']['steps'] if 'witness-sign-staged' not in (s.get('run') or '')]"
case_ arm-apks-are-accepted    ok  "" "for jn in ('sign-check', 'release-verify', 'release'): $J[jn]['steps'].append({'uses': 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333', 'with': {'name': 'apk-ubuntu-24.04-arm', 'path': 'apks/ubuntu-24.04-arm'}})"
case_ sign-check-arm-rec-check-path bad "sign-check names the arm64 runner's Check records" "$J['sign-check']['steps'][-1].setdefault('env', {})['P'] = 'rec-check/ubuntu-24.04-arm/witness-scanners'"
case_ release-second-chip-check bad "release names the second chip's Check records" "$J['release']['steps'].append({'uses': 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333', 'with': {'name': 'check-results-ubuntu-24.04-arm', 'path': 'x'}})"
case_ release-verify-second-chip-check bad "release-verify names the second chip's Check records" "$J['release-verify']['steps'].append({'uses': 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333', 'with': {'name': 'signed-witness-check-ubuntu-24.04-arm', 'path': 'x'}})"
case_ sign-check-digests-from-needs bad "reads record digests from needs" "$J['sign-check']['steps'].append({'run': 'x', 'env': {'D': \"\${{ needs.check.outputs.records }}\"}})"
tree_case check-phase-runs-acceptance "does not run bin/check-govulncheck.py and nothing else" bin/check-phase.sh "t = t + '\nbash bin/check-acceptance.sh gradle\n'"
tree_case check-phase-no-govulncheck "does not run bin/check-govulncheck.py and nothing else" bin/check-phase.sh "t = t.replace('check-govulncheck.py', 'check-other.py')"
tree_case check-phase-runs-guide "does not run bin/check-govulncheck.py and nothing else" bin/check-phase.sh "t = t + '\nbash bin/check-guide.sh --guide x\n'"

# ---- REQ-REL-017-AC15: merge ----
case_ merge-needs-more        bad "job merge needs" "$J['merge']['needs'] = ['release', 'verify', 'compare']"
case_ merge-needs-no-verify   bad "job merge needs" "$J['merge']['needs'] = ['release']"
case_ merge-needs-release-verify bad "job merge needs" "$J['merge']['needs'] = ['release-verify']"
case_ merge-environment-gone  bad "merge is not in the environment release-merge" "$J['merge'].pop('environment')"
case_ merge-environment-release bad "merge is not in the environment release-merge" "$J['merge']['environment'] = 'release'"
case_ merge-environment-agent   bad "merge is not in the environment release-merge" "$J['merge']['environment'] = 'agent'"
case_ merge-environment-upper   bad "merge is not in the environment release-merge" "$J['merge']['environment'] = 'RELEASE-MERGE'"
case_ merge-app-id-auditor      bad "the App token of merge is not made from the release-merge App's secrets" "[s['with'].__setitem__('app-id', '\${{ secrets.AUDITOR_APP_ID }}') for s in $J['merge']['steps'] if str(s.get('uses', '')).startswith('actions/create-github-app-token@')]"
case_ merge-key-auditor         bad "the App token of merge is not made from the release-merge App's secrets" "[s['with'].__setitem__('private-key', '\${{ secrets.AUDITOR_APP_PRIVATE_KEY }}') for s in $J['merge']['steps'] if str(s.get('uses', '')).startswith('actions/create-github-app-token@')]"
case_ merge-contents-write    bad "merge does not hold exactly contents read" "$J['merge']['permissions']['contents'] = 'write'"
case_ merge-id-token          bad "merge holds a key, an identity token or a registry credential" "$J['merge']['permissions']['id-token'] = 'write'"
case_ merge-packages          bad "merge holds a key, an identity token or a registry credential" "$J['merge']['permissions']['packages'] = 'write'"
case_ merge-aws-role          bad "merge holds a key, an identity token or a registry credential" "$J['merge']['steps'][-1].setdefault('env', {})['AWS_ROLE_ARN'] = 'arn:aws:iam::1:role/x'"
case_ merge-registry-credential bad "merge holds a key, an identity token or a registry credential" "$J['merge']['steps'][-1].setdefault('env', {})['DOCKERHUB_TOKEN'] = 'x'"
case_ merge-job-env           bad "merge has a job-level env" "$J['merge']['env'] = {'X': 'y'}"
case_ merge-no-guard          bad "merge does not carry inputs.mode != 'snapshot'" "$J['merge'].pop('if')"
case_ merge-no-token-step     bad "does not mint the auditor App's token" "$J['merge']['steps'] = [s for s in $J['merge']['steps'] if 'create-github-app-token' not in str(s.get('uses'))]"
case_ merge-token-twice       bad "does not mint the auditor App's token" "$J['merge']['steps'].append(dict([s for s in $J['merge']['steps'] if 'create-github-app-token' in str(s.get('uses'))][0]))"
case_ merge-token-pull-requests bad "is not for contents write and workflows write alone" "hit(s['with'].__setitem__('permission-pull-requests', 'write') for s in $J['merge']['steps'] if 'create-github-app-token' in str(s.get('uses')))"
case_ merge-token-workflows   ok "" "hit(s['with'].__setitem__('permission-workflows', 'write') for s in $J['merge']['steps'] if 'create-github-app-token' in str(s.get('uses')))"
case_ merge-token-workflows-read bad "is not for contents write and workflows write alone" "hit(s['with'].__setitem__('permission-workflows', 'read') for s in $J['merge']['steps'] if 'create-github-app-token' in str(s.get('uses')))"
case_ merge-token-workflows-missing bad "is not for contents write and workflows write alone" "hit(s['with'].pop('permission-workflows', None) for s in $J['merge']['steps'] if 'create-github-app-token' in str(s.get('uses')))"
case_ merge-token-read-only   bad "is not for contents write and workflows write alone" "hit(s['with'].__setitem__('permission-contents', 'read') for s in $J['merge']['steps'] if 'create-github-app-token' in str(s.get('uses')))"
case_ merge-token-no-permission bad "is not for contents write and workflows write alone" "hit(s['with'].pop('permission-contents') for s in $J['merge']['steps'] if 'create-github-app-token' in str(s.get('uses')))"
case_ merge-token-all-repositories bad "is not for this repository alone" "hit(s['with'].pop('repositories') for s in $J['merge']['steps'] if 'create-github-app-token' in str(s.get('uses')))"
case_ merge-token-two-repositories bad "is not for this repository alone" "hit(s['with'].__setitem__('repositories', 'cache,ops') for s in $J['merge']['steps'] if 'create-github-app-token' in str(s.get('uses')))"
case_ merge-token-other-app   bad "is not made from the release-merge App's secrets" "hit(s['with'].__setitem__('app-id', \"\${{ secrets.OTHER_APP_ID }}\") for s in $J['merge']['steps'] if 'create-github-app-token' in str(s.get('uses')))"
case_ merge-token-unused      bad "no step of merge uses the App token" "hit(s.__setitem__('env', {'GH_TOKEN': \"\${{ github.token }}\", 'TAG': \"\${{ github.ref_name }}\", 'COMMIT': \"\${{ github.sha }}\"}) for s in $J['merge']['steps'] if 'release-merge' in (s.get('run') or ''))"
case_ merge-other-secret      bad "a step of merge other than the token step names a secret" "$J['merge']['steps'][-1].setdefault('env', {})['K'] = \"\${{ secrets.OTHER }}\""
case_ merge-main-keep         bad "merge does not run bin/release-merge.sh main <tagged commit> incoming" "hit(s.__setitem__('run', s['run'].replace(' incoming ', ' keep ')) for s in $J['merge']['steps'] if 'release-merge' in (s.get('run') or ''))"
case_ merge-develop-incoming  bad "merge does not run bin/release-merge.sh main <tagged commit> incoming" "hit(s.__setitem__('run', s['run'].replace(' keep ', ' incoming ')) for s in $J['merge']['steps'] if 'release-merge' in (s.get('run') or ''))"
case_ merge-order-swapped     bad "merge does not run bin/release-merge.sh main <tagged commit> incoming" "hit(s.__setitem__('run', 'set -euo pipefail\nbash bin/release-merge.sh develop \"\$(git rev-parse origin/main)\" keep \"x\"\nbash bin/release-merge.sh main \"\$COMMIT\" incoming \"y\"\n') for s in $J['merge']['steps'] if 'release-merge' in (s.get('run') or ''))"
case_ merge-no-develop        bad "merge does not run bin/release-merge.sh main <tagged commit> incoming" "hit(s.__setitem__('run', 'bash bin/release-merge.sh main \"\$COMMIT\" incoming \"y\"\n') for s in $J['merge']['steps'] if 'release-merge' in (s.get('run') or ''))"
case_ merge-branch-tip        bad "merge names the release branch" "hit(s.__setitem__('run', s['run'].replace('\"\$COMMIT\"', 'origin/release/v1.2')) for s in $J['merge']['steps'] if 'release-merge' in (s.get('run') or ''))"
case_ merge-source-not-tagged bad "merge does not merge the TAGGED commit" "hit(s.__setitem__('env', dict(s['env'], COMMIT='abcdef')) for s in $J['merge']['steps'] if 'release-merge' in (s.get('run') or ''))"
case_ merge-source-main-sha   bad "merge does not merge the TAGGED commit" "hit(s.__setitem__('env', dict(s['env'], COMMIT=\"\${{ github.event.repository.default_branch }}\")) for s in $J['merge']['steps'] if 'release-merge' in (s.get('run') or ''))"

# ---- REQ-REL-017-AC16: release-failed ----
case_ failed-misses-merge     bad "release-failed must need every job of the tag path" "$J['release-failed']['needs'] = [n for n in $J['release-failed']['needs'] if n != 'merge']"
case_ failed-misses-verify    bad "release-failed must need every job of the tag path" "$J['release-failed']['needs'] = [n for n in $J['release-failed']['needs'] if n != 'verify']"
case_ failed-misses-live-test bad "release-failed must need every job of the tag path" "$J['release-failed']['needs'] = [n for n in $J['release-failed']['needs'] if n != 'live-test-release']"
case_ failed-needs-rebuild    bad "release-failed must need every job of the tag path" "$J['release-failed']['needs'] = $J['release-failed']['needs'] + ['rebuild-apk']"
case_ failed-contents-write   bad "release-failed does not hold exactly contents read and issues write" "$J['release-failed']['permissions']['contents'] = 'write'"
case_ failed-no-issues        bad "release-failed does not hold exactly contents read and issues write" "$J['release-failed']['permissions'].pop('issues')"
case_ failed-pull-requests    bad "release-failed does not hold exactly contents read and issues write" "$J['release-failed']['permissions']['pull-requests'] = 'write'"
case_ failed-id-token         bad "release-failed does not hold exactly contents read and issues write" "$J['release-failed']['permissions']['id-token'] = 'write'"
case_ failed-no-always        bad "release-failed does not run, after any job failed" "$J['release-failed']['if'] = \"\${{ inputs.mode != 'snapshot' && (contains(needs.*.result, 'failure') || needs.release.result == 'cancelled') }}\""
case_ failed-no-cancelled     bad "release-failed does not run, after any job failed" "$J['release-failed']['if'] = \"\${{ inputs.mode != 'snapshot' && always() && contains(needs.*.result, 'failure') }}\""
case_ failed-no-failure       bad "release-failed does not run, after any job failed" "$J['release-failed']['if'] = \"\${{ inputs.mode != 'snapshot' && always() && needs.release.result == 'cancelled' }}\""
case_ failed-in-snapshot      bad "release-failed does not run, after any job failed" "$J['release-failed']['if'] = \"\${{ always() && (contains(needs.*.result, 'failure') || needs.release.result == 'cancelled') }}\""
case_ failed-no-issue         bad "release-failed does not open an issue" "$J['release-failed']['steps'][0]['run'] = 'echo failed'"
case_ failed-no-tag-name      bad "does not name the tag, the result and the run" "$J['release-failed']['steps'][0]['run'] = 'gh issue create --title failed --body \"x\"'; $J['release-failed']['steps'][0]['env'] = {'GH_TOKEN': \"\${{ github.token }}\"}"
case_ failed-retries          bad "nothing retries" "$J['release-failed']['steps'][0]['run'] = $J['release-failed']['steps'][0]['run'] + '\ngh run rerun \$GITHUB_RUN_ID --failed\n'"
case_ failed-pushes           bad "nothing retries" "$J['release-failed']['steps'][0]['run'] = $J['release-failed']['steps'][0]['run'] + '\ngit push origin HEAD\n'"
case_ failed-environment      bad "release-failed holds an identity token or an environment" "$J['release-failed']['environment'] = 'agent'"

# ---- REQ-REL-017-AC17: verify, compare and merge install no tool, pin their actions, sign nothing keylessly ----
for jn in verify compare merge; do
  case_ "$jn-installs-a-tool"  bad "$jn installs a tool" "$J['$jn']['steps'].insert(1, {'name': 'install', 'run': 'bash bin/install-scanner.sh cosign'})"
  case_ "$jn-apt-get"          bad "$jn installs a tool" "$J['$jn']['steps'].insert(1, {'name': 'install', 'run': 'sudo apt-get install -y skopeo'})"
  case_ "$jn-pip-install"      bad "$jn installs a tool" "$J['$jn']['steps'].insert(1, {'name': 'install', 'run': 'pip install yq'})"
  case_ "$jn-curl"             bad "$jn installs a tool" "$J['$jn']['steps'].insert(1, {'name': 'fetch', 'run': 'curl -sSL https://example.invalid/tool -o /usr/local/bin/tool'})"
  case_ "$jn-setup-action"     bad "$jn uses the action actions/setup-go" "$J['$jn']['steps'].insert(1, {'uses': 'actions/setup-go@0123456789abcdef0123456789abcdef01234567'})"
  case_ "$jn-keyless"          bad "$jn signs or names keyless signing" "$J['$jn']['steps'].insert(1, {'name': 'sign', 'run': 'cosign sign --yes ghcr.io/fosterstack/cache:x'})"
  case_ "$jn-unpinned-action"  bad "not pinned by a full digest" "hit(s.__setitem__('uses', s['uses'].split('@')[0] + '@v4') for s in $J['$jn']['steps'] if s.get('uses'))"
done
tree_case script-verify-installs   "bin/release-tag-verify.sh installs a tool" bin/release-tag-verify.sh "t = t + '\napt-get install -y skopeo\n'"
tree_case script-compare-installs  "bin/release-candidate-compare.sh installs a tool" bin/release-candidate-compare.sh "t = t + '\npip install yq\n'"
tree_case script-merge-installs    "bin/release-merge.sh installs a tool" bin/release-merge.sh "t = t + '\ncurl -sSL https://example.invalid/x | sh\n'"
tree_case script-verify-keyless    "bin/release-tag-verify.sh signs or names keyless signing" bin/release-tag-verify.sh "t = t + '\ncosign sign --yes x\n'"
tree_case script-merge-keyless     "bin/release-merge.sh signs or names keyless signing" bin/release-merge.sh "t = t + '\ngitsign commit\n'"
# the version comment after each pinned hash is read from the text of the real file
raw_case() { # raw_case NAME WORD PYEDIT: the text t of the real release.yml edited as text (job_lines(t, JOB) gives the first and last line index of a job)
  local t="$work/raw-$1.yml"; cp "$root/.github/workflows/release.yml" "$t"
  python3 - "$t" "$3" <<'PY' || { failn=$((failn+1)); echo "FAIL $1 (the mutation did not apply)"; return 0; }
import re, sys
p, edit = sys.argv[1], sys.argv[2]
lines = open(p).read().split("\n")
def job_lines(job):
    start = [i for i, l in enumerate(lines) if re.fullmatch(r"  %s:\s*" % re.escape(job), l)]
    assert start, "no such job"
    end = next((i for i in range(start[0] + 1, len(lines)) if re.fullmatch(r"  [A-Za-z0-9_-]+:\s*", lines[i])), len(lines))
    return start[0], end
exec(edit)
open(p, "w").write("\n".join(lines))
PY
  local out rc=0
  out=$(RELEASE_WF_RAW=1 python3 "$work/judge.py" "$t" "$root" 2>&1) || rc=$?
  if [ "$rc" = 1 ] && grep -Fq -- "$2" <<< "$out"; then pass=$((pass+1)); echo "PASS $1 -> refused ($2)"
  else failn=$((failn+1)); echo "FAIL $1 -> rc=$rc, wanted a refusal containing '$2': ${out:0:400}"; fi
}
for jn in verify compare merge scan; do
  raw_case "$jn-action-no-version-comment" "$jn: the action line is not pinned to a full commit hash with its version comment" "a, b = job_lines('$jn'); i = next(i for i in range(a, b) if 'uses:' in lines[i]); lines[i] = re.sub(r'\s+#.*\$', '', lines[i])"
  raw_case "$jn-action-tag-not-hash"       "$jn: the action line is not pinned to a full commit hash with its version comment" "a, b = job_lines('$jn'); i = next(i for i in range(a, b) if 'uses:' in lines[i]); lines[i] = re.sub(r'@[0-9a-f]{40}', '@v4', lines[i])"
done

# ---- REQ-REL-017-AC11: the sign jobs, the key, the id-token list ----
tree_case id-token-list-keeps-persona "lists ['live-test-release', 'persona-uat-rc'" .github/policy/id-token-jobs.json "o['jobs'].append({'workflow': 'release.yml', 'job': 'persona-uat-rc', 'reason': 'x'})"
tree_case id-token-list-keeps-sign-rebuild "sign-rebuild" .github/policy/id-token-jobs.json "o['jobs'].append({'workflow': 'release.yml', 'job': 'sign-rebuild', 'reason': 'x'})"
tree_case id-token-list-no-sign-tag ".github/policy/id-token-jobs.json lists" .github/policy/id-token-jobs.json "o['jobs'] = [r for r in o['jobs'] if not (r['workflow'] == 'release.yml' and r['job'] == 'sign-tag')]"
tree_case id-token-list-no-sign-check ".github/policy/id-token-jobs.json lists" .github/policy/id-token-jobs.json "o['jobs'] = [r for r in o['jobs'] if not (r['workflow'] == 'release.yml' and r['job'] == 'sign-check')]"
tree_case id-token-list-no-sign ".github/policy/id-token-jobs.json lists" .github/policy/id-token-jobs.json "o['jobs'] = [r for r in o['jobs'] if not (r['workflow'] == 'release.yml' and r['job'] == 'sign')]"
tree_case id-token-list-extra-merge ".github/policy/id-token-jobs.json lists" .github/policy/id-token-jobs.json "o['jobs'].append({'workflow': 'release.yml', 'job': 'merge', 'reason': 'x'})"
for jn in sign sign-check; do
  case_ "$jn-no-environment"  bad "$jn is not in the environment sign" "$J['$jn'].pop('environment')"
  case_ "$jn-environment-release" bad "$jn is not in the environment sign" "$J['$jn']['environment'] = 'release'"
  w="$jn does not hold"
  case_ "$jn-no-id-token"     bad "$w" "$J['$jn']['permissions'].pop('id-token')"
  case_ "$jn-contents-write"  bad "$w" "$J['$jn']['permissions']['contents'] = 'write'"
  case_ "$jn-no-federation"   bad "$jn does not carry exactly the three KMS federation literals" "$J['$jn'].pop('env')"
  case_ "$jn-env-extra"       bad "$jn does not carry exactly the three KMS federation literals" "$J['$jn']['env']['X'] = 'y'"
  case_ "$jn-env-role-gone"   bad "$jn does not carry exactly the three KMS federation literals" "$J['$jn']['env'].pop('AWS_ROLE_ARN')"
  case_ "$jn-env-from-input"  bad "$jn does not carry exactly the three KMS federation literals" "$J['$jn']['env']['AWS_ROLE_ARN'] = \"\${{ inputs.role }}\""
  case_ "$jn-step-carries-role" bad "a step of $jn carries a KMS federation literal" "$J['$jn']['steps'][-1].setdefault('env', {})['AWS_REGION'] = 'us-east-1'"
  case_ "$jn-takes-input"     bad "$jn takes an input or a secret" "$J['$jn']['with'] = {'x': 'y'}"
  case_ "$jn-digests-not-from-build" bad "$jn does not read Build's digests" "$J['$jn']['steps'] = [dict(s, **{'env': {k: v.replace('needs.build-assemble.outputs.digests', 'needs.sign.outputs.digests') for k, v in (s.get('env') or {}).items()}}) if s.get('env') else s for s in $J['$jn']['steps']]"
  case_ "$jn-runs-no-sign-records" bad "does not run chain-verify.py sign-records" "$J['$jn']['steps'] = [s for s in $J['$jn']['steps'] if 'sign-records' not in (s.get('run') or '')]"
done
case_ release-job-packages-gone bad "the release job does not hold exactly contents write and packages write" "$J['release']['permissions'].pop('packages')"
case_ release-job-extra-permission bad "the release job does not hold exactly contents write and packages write" "$J['release']['permissions']['actions'] = 'read'"
case_ release-no-signed-download bad "the release job does not download release-signed into release-signed" "$J['release']['steps'] = [s for s in $J['release']['steps'] if (s.get('with') or {}).get('name') != 'release-signed']"
case_ release-signed-download-elsewhere bad "the release job does not download release-signed into release-signed" "hit(s['with'].__setitem__('path', 'signatures') for s in $J['release']['steps'] if (s.get('with') or {}).get('name') == 'release-signed')"
case_ release-verify-step-env bad "a step of the release job other than release-publish, release-sign and release-assets carries env" "hit(s.__setitem__('env', {'X': 'y'}) for s in $J['release']['steps'] if 'witnessed.sh release-verify' in (s.get('run') or ''))"
case_ release-publish-env-extra bad "does not carry exactly DOCKERHUB_USERNAME, DOCKERHUB_TOKEN and GH_TOKEN" "hit(s['env'].__setitem__('X', 'y') for s in $J['release']['steps'] if 'witnessed.sh release-publish' in (s.get('run') or ''))"
case_ release-job-local-witness bad "through bin/witnessed.sh" "hit(s.__setitem__('run', s['run'].replace('witnessed.sh', 'witnessed-local.sh')) for s in $J['release']['steps'] if 'witnessed.sh release-publish' in (s.get('run') or ''))"
case_ release-job-no-publish bad "does not run exactly release-verify, release-apks, release-publish" "$J['release']['steps'] = [s for s in $J['release']['steps'] if 'release-publish' not in (s.get('run') or '')]"
case_ release-job-verify-step bad "does not run exactly release-verify, release-apks, release-publish" "i = [i for i, s in enumerate($J['release']['steps']) if 'witnessed.sh release-publish' in (s.get('run') or '')][0]; $J['release']['steps'].insert(i, {'name': 'release-sign-verify', 'run': 'bash bin/witnessed.sh release-sign-verify bin/release-sign-verify.sh'})"
case_ release-job-assets-first bad "does not run exactly release-verify, release-apks, release-publish" "a = [i for i, s in enumerate($J['release']['steps']) if 'release-assets.sh' in (s.get('run') or '')][0]; b = [i for i, s in enumerate($J['release']['steps']) if 'release-postverify.sh' in (s.get('run') or '')][0]; $J['release']['steps'][a], $J['release']['steps'][b] = $J['release']['steps'][b], $J['release']['steps'][a]"
case_ release-runs-signatures bad "job release runs a signing command" "$J['release']['steps'].append({'run': 'bash bin/release-signatures.sh'})"
case_ sign-check-no-signatures bad "sign-check does not run" "$J['sign-check']['steps'] = [s for s in $J['sign-check']['steps'] if 'release-signatures.sh' not in (s.get('run') or '')]"
case_ sign-check-signatures-with-if bad "sign-check does not run" "hit(s.__setitem__('if', \"\${{ !contains(github.ref_name, '-') }}\") for s in $J['sign-check']['steps'] if 'release-signatures.sh' in (s.get('run') or ''))"
case_ sign-check-no-release-signed bad "sign-check does not upload release-signed" "$J['sign-check']['steps'] = [s for s in $J['sign-check']['steps'] if (s.get('with') or {}).get('name') != 'release-signed']"
case_ sign-check-gh-token bad "sign-check names a secret" "$J['sign-check']['steps'][-1].setdefault('env', {})['GH_TOKEN'] = \"\${{ github.token }}\""
# no other job holds the key, the environment or a signing command
for jn in build-assemble rebuild-assemble check release release-verify compare verify merge release-failed; do
  case_ "$jn-names-the-role"    bad "job $jn names AWS_ROLE_ARN" "$J['$jn'].setdefault('env', {}); $J['$jn']['env']['AWS_ROLE_ARN'] = 'arn:aws:iam::1:role/x'"
  case_ "$jn-runs-release-signatures" bad "job $jn runs a signing command" "$J['$jn']['steps'].append({'run': 'bash bin/release-signatures.sh'})"
done
case_ release-runs-sign-subcommand bad "job release runs a signing command" "$J['release']['steps'].append({'run': 'python3 -I -B bin/chain-verify.py sign --check'})"
case_ release-holds-id-token  bad "the release job holds an identity token" "$J['release']['permissions']['id-token'] = 'write'"
case_ release-holds-id-token-read bad "the release job holds an identity token" "$J['release']['permissions']['id-token'] = 'read'"
case_ live-test-names-kms     bad "names RELEASE_KMS_KEY_REF" "$J['live-test-release'].setdefault('env', {}); $J['live-test-release']['env']['RELEASE_KMS_KEY_REF'] = 'x'"
case_ live-test-release-env-sign bad "job live-test-release is in the environment sign" "$J['live-test-release']['environment'] = 'sign'"
case_ live-test-other-environment bad "live-test-release is not in the environment live-test" "$J['live-test-release']['environment'] = 'agent'"

# ---- REQ-REL-017-AC18: the scanner policy and the release gate job scan ----
tree_case scanners-ci-list-wrong "scanners.json does not list ci" .github/policy/scanners.json "o['ci'] = ['grype']"
tree_case scanners-ci-list-gone "scanners.json does not list ci" .github/policy/scanners.json "o.pop('ci', None)"
tree_case scanners-ci-has-trivy "scanners.json does not list ci" .github/policy/scanners.json "o['ci'] = ['grype', 'osv-scanner', 'trivy']"
tree_case scanners-release-list-gone "scanners.json does not list release" .github/policy/scanners.json "o.pop('release', None)"
tree_case scanners-release-has-grype "scanners.json does not list release" .github/policy/scanners.json "o['release'] = ['inspector', 'scout', 'google', 'grype']"
tree_case scanners-release-lacks-google "scanners.json does not list release" .github/policy/scanners.json "o['release'] = ['inspector', 'scout']"
case_ scan-needs-compare-gone bad "scan does not need exactly build-assemble and compare" "$J['scan']['needs'] = ['build-assemble']"
case_ scan-needs-build-gone bad "scan does not need exactly build-assemble and compare" "$J['scan']['needs'] = ['compare']"
case_ scan-needs-extra bad "scan does not need exactly build-assemble and compare" "$J['scan']['needs'] = ['build-assemble', 'compare', 'verify']"
case_ scan-runs-in-snapshot bad "scan does not carry inputs.mode != 'snapshot'" "$J['scan'].pop('if', None)"
case_ scan-snapshot-only bad "scan does not carry inputs.mode != 'snapshot'" "$J['scan']['if'] = \"\${{ inputs.mode == 'snapshot' }}\""
case_ scan-no-environment bad "scan is not in the environment agent" "$J['scan'].pop('environment')"
case_ scan-environment-sign bad "scan is not in the environment agent" "$J['scan']['environment'] = 'sign'"
case_ scan-environment-release bad "scan is not in the environment agent" "$J['scan']['environment'] = 'release'"
case_ scan-id-token-gone bad "scan does not hold exactly contents read and id-token write" "$J['scan']['permissions'].pop('id-token')"
case_ scan-contents-write bad "scan does not hold exactly contents read and id-token write" "$J['scan']['permissions']['contents'] = 'write'"
case_ scan-packages-read bad "scan does not hold exactly contents read and id-token write" "$J['scan']['permissions']['packages'] = 'read'"
case_ scan-job-env bad "scan has a job-level env" "$J['scan']['env'] = {'X': 'y'}"
case_ scan-names-role bad "scan names the release signing key or role" "$J['scan']['steps'].append({'env': {'AWS_ROLE_ARN': 'arn:aws:iam::1:role/x'}, 'run': 'true'})"
case_ sign-needs-scan-gone bad "sign does not need scan" "$J['sign']['needs'] = [n for n in $J['sign']['needs'] if n != 'scan']"
for other in grype osv-scanner trivy snyk; do
  case_ "scan-runs-$other" bad "scan names a scanner other than inspector, scout and google" "$J['scan']['steps'].append({'run': 'bash bin/run-$other.sh'})"
done
case_ scan-tally-gone bad "scan does not run bin/panel.py tally" "$J['scan']['steps'] = [s for s in $J['scan']['steps'] if 'panel.py' not in (s.get('run') or '')]"
case_ scan-tally-no-gate bad "scan runs bin/panel.py tally without --gate" "hit(s.__setitem__('run', s['run'].replace('--gate', '--no-gate-here')) for s in $J['scan']['steps'] if 'panel.py' in (s.get('run') or ''))"
case_ scan-secret-in-script bad "scan puts a secret or token expression in script text" "$J['scan']['steps'].append({'name': 'x', 'run': 'echo \"\${{ secrets.DOCKERHUB_TOKEN }}\"'})"
case_ scan-github-token-in-script bad "scan puts a secret or token expression in script text" "$J['scan']['steps'].append({'name': 'y', 'run': 'curl -H \"Authorization: \${{ github.token }}\" x'})"
case_ scan-extra-action-tag bad "scan: the action" "$J['scan']['steps'].append({'uses': 'actions/checkout@v4'})"
case_ scan-extra-action-short bad "scan: the action" "$J['scan']['steps'].append({'uses': 'actions/checkout@0123abc'})"
tree_case id-token-list-no-scan ".github/policy/id-token-jobs.json lists" .github/policy/id-token-jobs.json "o['jobs'] = [r for r in o['jobs'] if not (r['workflow'] == 'release.yml' and r['job'] == 'scan')]"
case_ merge-holds-id-token bad "the jobs holding id-token are" "$J['merge']['permissions']['id-token'] = 'write'"

# ---- the snapshot reach (REQ-CHAIN-004-AC14, REQ-REL-017-AC1): a job that writes, merges, signs or holds a token, an environment or a secret must carry the snapshot guard ----
case_ extra-writer-in-snapshot bad "reachable in snapshot mode" "$J['hostile-verdict']['permissions'] = {'contents': 'write'}"
case_ build-apk-gets-id-token bad "reachable in snapshot mode" "$J['build-apk']['permissions']['id-token'] = 'write'"
case_ rebuild-assemble-writes bad "reachable in snapshot mode" "$J['rebuild-assemble']['permissions']['packages'] = 'write'"
case_ live-test-writes-in-snapshot bad "reachable in snapshot mode" "$J['live-test-release'].pop('if', None)"
case_ failed-writes-in-snapshot bad "reachable in snapshot mode" "$J['release-failed']['if'] = 'always()'"
case_ hostile-in-environment  bad "reachable in snapshot mode" "$J['hostile-verify']['environment'] = 'agent'"
case_ compare-reads-a-secret-in-snapshot bad "reachable in snapshot mode" "$J['compare']['steps'][-1].setdefault('env', {})['K'] = \"\${{ secrets.X }}\""

# ---- Build (REQ-CHAIN-004-AC1, AC12) ----
case_ build-apk-one-runner    bad "build-apk is not a matrix over the two native runners" "$J['build-apk']['strategy']['matrix'][list($J['build-apk']['strategy']['matrix'])[0]] = ['ubuntu-24.04']"
case_ build-apk-checks-read   bad "build-apk does not hold exactly contents read" "$J['build-apk']['permissions']['checks'] = 'read'"
case_ build-apk-packages-write bad "build-apk does not hold exactly" "$J['build-apk']['permissions']['packages'] = 'write'"
case_ build-assemble-matrix   bad "build-assemble is not one job" "$J['build-assemble']['strategy'] = {'matrix': {'r': ['ubuntu-24.04']}}"
case_ build-assemble-arm      bad "build-assemble is not one job" "$J['build-assemble']['runs-on'] = 'ubuntu-24.04-arm'"
case_ build-assemble-checks   bad "build-assemble is not one job" "$J['build-assemble']['permissions']['checks'] = 'read'"
for jn in build-apk build-assemble rebuild-apk rebuild-assemble; do
  case_ "$jn-no-guard-step"   bad "$jn: the step right after the checkout is not the mode guard" "del $J['$jn']['steps'][1]"
  case_ "$jn-guard-not-mode"  bad "$jn: the step right after the checkout is not the mode guard" "$J['$jn']['steps'][1]['env'] = {'MODE': 'release'}"
  case_ "$jn-no-persist-false" bad "$jn: the first step is not the checkout with persist-credentials: false" "$J['$jn']['steps'][0]['with'] = {}"
  case_ "$jn-env"             bad "$jn carries env" "$J['$jn']['env'] = {'X': 'y'}"
  case_ "$jn-container"       bad "chain job $jn carries container" "$J['$jn']['container'] = 'alpine'"
  case_ "$jn-snapshot-step-ungated" bad "the snapshot Witness step" "hit(s.pop('if', None) for s in $J['$jn']['steps'] if 'witnessed' in (s.get('run') or '') and 'snapshot' in (s.get('run') or ''))"
  case_ "$jn-release-step-ungated" bad "the release Witness step" "hit(s.pop('if', None) for s in $J['$jn']['steps'] if 'witnessed' in (s.get('run') or '') and 'snapshot' not in (s.get('run') or ''))"
  case_ "$jn-snapshot-step-token" bad "the snapshot Witness step" "hit(s.__setitem__('env', {'GH_TOKEN': '\${{ github.token }}'}) for s in $J['$jn']['steps'] if 'witnessed' in (s.get('run') or '') and 'snapshot' in (s.get('run') or ''))"
  case_ "$jn-snapshot-step-name" bad "does not have exactly the two Witness steps" "hit(s.__setitem__('run', s['run'].replace('snapshot-', 'snap-', 1)) for s in $J['$jn']['steps'] if 'witnessed' in (s.get('run') or '') and 'snapshot' in (s.get('run') or ''))"
  case_ "$jn-third-witness-step" bad "does not have exactly the two Witness steps" "$J['$jn']['steps'].append({'run': 'bash bin/witnessed-local.sh extra bin/build-stage-apk.sh'})"
  case_ "$jn-id-token"        bad "holds an id-token or packages write" "$J['$jn']['permissions']['id-token'] = 'write'"
done
case_ build-apk-snapshot-script bad "runs another script" "hit(s.__setitem__('run', s['run'].replace('build-stage-snapshot-apk.sh', 'build-stage-apk.sh')) for s in $J['build-apk']['steps'] if 'snapshot-apk' in (s.get('run') or ''))"
case_ rebuild-assemble-snapshot-script bad "runs another script" "hit(s.__setitem__('run', s['run'].replace('build-stage-assemble.sh', 'build-stage-apk.sh')) for s in $J['rebuild-assemble']['steps'] if 'snapshot-rebuild' in (s.get('run') or ''))"
case_ rebuild-assemble-snapshot-arg bad "another stage argument" "hit(s.__setitem__('run', s['run'].replace('snapshot-rapk', 'rapk')) for s in $J['rebuild-assemble']['steps'] if 'snapshot-rebuild' in (s.get('run') or ''))"
case_ rebuild-assemble-release-arg bad "another stage argument" "hit(s.__setitem__('run', s['run'].replace('assemble.sh rapk', 'assemble.sh apk')) for s in $J['rebuild-assemble']['steps'] if 'witnessed-local.sh rebuild ' in (s.get('run') or ''))"
case_ build-assemble-snapshot-arg bad "another stage argument" "hit(s.__setitem__('run', s['run'].replace('snapshot-apk', 'apk')) for s in $J['build-assemble']['steps'] if 'snapshot-build' in (s.get('run') or ''))"
case_ build-assemble-release-arg bad "another stage argument" "hit(s.__setitem__('run', s['run'].replace('assemble.sh apk', 'assemble.sh rapk')) for s in $J['build-assemble']['steps'] if 'witnessed-local.sh build ' in (s.get('run') or ''))"
case_ build-hostile-input     bad "workflow_call still takes a hostile input" "d['on']['workflow_call']['inputs']['hostile'] = {'type': 'boolean'}"

# the hostile Build step runs in every build (REQ-CHAIN-004-AC19)
case_ hostile-step-only-rc    bad "carries a condition" "hit(s.__setitem__('if', \"\${{ contains(github.ref_name, '-rc') }}\") for jn in ('build-apk', 'build-assemble') for s in $J[jn]['steps'] if 'chain-hostile-step.sh' in (s.get('run') or ''))"
case_ hostile-step-input      bad "carries a condition" "hit(s.__setitem__('if', '\${{ inputs.hostile }}') for jn in ('build-apk', 'build-assemble') for s in $J[jn]['steps'] if 'chain-hostile-step.sh' in (s.get('run') or ''))"
case_ hostile-step-snapshot-skipped bad "carries a condition" "hit(s.__setitem__('if', \"\${{ inputs.mode != 'snapshot' }}\") for jn in ('build-apk', 'build-assemble') for s in $J[jn]['steps'] if 'chain-hostile-step.sh' in (s.get('run') or ''))"
case_ hostile-step-gone       bad "not run by exactly one step" "for jn in ('build-apk', 'build-assemble'): $J[jn]['steps'] = [s for s in $J[jn]['steps'] if 'chain-hostile-step.sh' not in (s.get('run') or '')]"
case_ hostile-step-twice      bad "not run by exactly one step" "$J['build-apk']['steps'].append({'run': 'bash bin/chain-hostile-step.sh'}); $J['build-assemble']['steps'].append({'run': 'bash bin/chain-hostile-step.sh'})"
case_ hostile-step-token      bad "holds a token or an env" "hit(s.__setitem__('env', {'GH_TOKEN': '\${{ github.token }}'}) for jn in ('build-apk', 'build-assemble') for s in $J[jn]['steps'] if 'chain-hostile-step.sh' in (s.get('run') or ''))"
case_ hostile-output-back     bad "exposes a hostile output" "$J['build-assemble'].setdefault('outputs', {})['hostile'] = \"\${{ github.ref_name }}\""

# Rebuild, snapshot callers only (REQ-CHAIN-005-AC1, AC7)
case_ rebuild-apk-one-runner  bad "rebuild-apk is not ONE job with a matrix over both chips" "$J['rebuild-apk']['strategy']['matrix'][list($J['rebuild-apk']['strategy']['matrix'])[0]] = ['ubuntu-24.04']"
case_ rebuild-apk-no-matrix   bad "rebuild-apk is not ONE job" "$J['rebuild-apk'].pop('strategy')"
for jn in rebuild-apk rebuild-assemble; do
  case_ "$jn-record-signed"      bad "$jn does not download the unsigned record artifact witness-build" "hit(s['with'].__setitem__('name', 'signed-witness-build') for s in $J['$jn']['steps'] if 'witness-build' in (s.get('with') or {}).get('name', ''))"
  case_ "$jn-record-gone"        bad "$jn does not download the unsigned record artifact witness-build" "$J['$jn']['steps'] = [s for s in $J['$jn']['steps'] if 'witness-build' not in (s.get('with') or {}).get('name', '')]"
  case_ "$jn-record-by-mode"     bad "$jn does not download the unsigned record artifact witness-build" "hit(s.__setitem__('if', \"\${{ inputs.mode != 'snapshot' }}\") for s in $J['$jn']['steps'] if 'witness-build' in (s.get('with') or {}).get('name', ''))"
  case_ "$jn-record-elsewhere"   bad "$jn does not download the unsigned record artifact witness-build" "hit(s['with'].__setitem__('path', 'records') for s in $J['$jn']['steps'] if 'witness-build' in (s.get('with') or {}).get('name', ''))"
  case_ "$jn-record-twice"       bad "$jn does not download the unsigned record artifact witness-build" "$J['$jn']['steps'].append({'uses': 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333', 'with': {'name': 'signed-witness-build', 'path': 'witness-build'}})"
done
case_ rebuild-permissions     bad "rebuild-apk does not hold exactly contents read" "$J['rebuild-apk']['permissions']['checks'] = 'read'"
case_ rebuild-assemble-arm    bad "rebuild-assemble does not run on ubuntu-24.04" "$J['rebuild-assemble']['runs-on'] = 'ubuntu-24.04-arm'"
case_ rebuild-apk-outputs     bad "rebuild-apk has job outputs" "$J['rebuild-apk']['outputs'] = {'records': 'x'}"
case_ rebuild-apk-no-record-upload bad "rebuild-apk does not upload one record artifact" "$J['rebuild-apk']['steps'] = [s for s in $J['rebuild-apk']['steps'] if not str((s.get('with') or {}).get('name', '')).startswith('rebuild-records-')]"

# who may call release.yml (REQ-CHAIN-003-AC5): a second caller, a stage file, a missing callee
caller_case() { # caller_case NAME want WORD FILE PYEDIT: judge the real release.yml against a scratch directory whose FILE is edited
  local t="$work/tree-$1"; rm -rf "$t"; mkdir -p "$t/.github/workflows" "$t/.github/policy" "$t/bin"; cp "$root"/.github/workflows/*.y*ml "$t/.github/workflows/"; cp "$root"/.github/policy/id-token-jobs.json "$t/.github/policy/"; cp "$root"/bin/check-phase*.sh "$t/bin/" 2> /dev/null || true
  python3 - "$t/.github/workflows/$4" "$5" <<'PY'
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False, width=100000)
PY
  local out rc=0
  out=$(RELEASE_WF_CALLERS=1 python3 "$work/judge.py" "$t/.github/workflows/release.yml" "$t" 2>&1) || rc=$?
  if [ "$rc" = 1 ] && grep -Fq -- "$3" <<< "$out"; then pass=$((pass+1)); echo "PASS $1 -> refused ($3)"
  else failn=$((failn+1)); echo "FAIL $1 -> rc=$rc, wanted a refusal containing '$3': ${out:0:400}"; fi
}
caller_case ci-calls-release      bad "ci.yml job extra calls release.yml" ci.yml "d['jobs']['extra'] = {'uses': './.github/workflows/release.yml', 'with': {'mode': 'snapshot'}}"
caller_case auditor-calls-release bad "auditor.yml job extra calls release.yml" auditor.yml "d['jobs']['extra'] = {'uses': 'fosterstack/cache/.github/workflows/release.yml@0123456789abcdef0123456789abcdef01234567'}"
caller_case ci-step-calls-release bad "calls release.yml" ci.yml "d['jobs']['ci']['steps'].append({'uses': './.github/workflows/release.yml'})"
caller_case rescan-calls-stage    bad "calls a stage-*.yml file" main-candidate-rescan.yml "d['jobs']['build']['uses'] = './.github/workflows/stage-build.yml'"
caller_case rescan-calls-missing  bad "which does not exist" main-candidate-rescan.yml "d['jobs']['extra'] = {'uses': './.github/workflows/nothing.yml'}"
caller_case other-job-calls-stage bad "calls a stage-*.yml file" main-candidate-rescan.yml "d['jobs']['artifact-acceptance'] = {'needs': 'build', 'uses': './.github/workflows/stage-acceptance-artifacts.yml'}"

caller_case ci-job-names-key-ref           bad "ci.yml names the key role or the environment sign" ci.yml "d['jobs']['extra'] = {'runs-on': 'ubuntu-24.04', 'env': {'RELEASE_KMS_KEY_REF': 'awskms:///alias/x'}, 'steps': []}"
caller_case rescan-job-in-environment-sign bad "main-candidate-rescan.yml names the key role or the environment sign" main-candidate-rescan.yml "d['jobs']['extra'] = {'runs-on': 'ubuntu-24.04', 'environment': 'sign', 'steps': []}"

# ---- REQ-REL-018-AC1: the hotfix start's triggers and guards ----
GE="github.event_name == 'workflow_dispatch'"; GR="github.ref == 'refs/heads/main'"; GW="startsWith(github.workflow_ref, format('{0}/.github/workflows/release.yml@', github.repository))"
HC="$J['hotfix-check']"; ST="$J['sign-tag']"; CU="$J['cut']"
for jn in hotfix-check sign-tag cut; do
  case_ "hotfix-$jn-if-gone"         bad "hotfix job $jn does not carry all three conditions" "$J['$jn'].pop('if')"
  case_ "hotfix-$jn-no-event"        bad "hotfix job $jn does not carry all three conditions" "$J['$jn']['if'] = \"\${{ $GR && $GW }}\""
  case_ "hotfix-$jn-no-main"         bad "hotfix job $jn does not carry all three conditions" "$J['$jn']['if'] = \"\${{ $GE && $GW }}\""
  case_ "hotfix-$jn-any-branch"      bad "hotfix job $jn does not carry all three conditions" "$J['$jn']['if'] = \"\${{ $GE && startsWith(github.ref, 'refs/heads/') && $GW }}\""
  case_ "hotfix-$jn-no-workflow-ref" bad "hotfix job $jn does not carry all three conditions" "$J['$jn']['if'] = \"\${{ $GE && $GR }}\""
  case_ "hotfix-$jn-on-tag-push"     bad "hotfix job $jn does not carry all three conditions" "$J['$jn']['if'] = \"\${{ github.event_name == 'push' && $GR && $GW }}\""
  case_ "hotfix-$jn-mode-gate"       bad "hotfix job $jn decides on inputs.mode" "$J['$jn']['if'] = \"\${{ inputs.mode != 'snapshot' && $GE && $GR && $GW }}\""
  case_ "hotfix-$jn-continue-on-error" bad "hotfix job $jn is not a plain job" "$J['$jn']['continue-on-error'] = 'true'"
  case_ "hotfix-$jn-container"       bad "hotfix job $jn is not a plain job" "$J['$jn']['container'] = 'alpine'"
  case_ "hotfix-$jn-no-permissions"  bad "hotfix job $jn declares no permissions" "$J['$jn'].pop('permissions')"
  case_ "hotfix-$jn-checks-out-the-branch" bad "hotfix job $jn checks out" "hit(s.setdefault('with', {}).__setitem__('ref', \"\${{ inputs.\" + list(d['on']['workflow_dispatch']['inputs'])[0] + \" }}\") for s in $J['$jn']['steps'] if 'actions/checkout@' in str(s.get('uses')))"
  case_ "hotfix-$jn-splices-the-input" bad "hotfix job $jn splices the branch name into a script" "$J['$jn']['steps'].append({'run': 'echo \${{ inputs.' + list(d['on']['workflow_dispatch']['inputs'])[0] + ' }}'})"
  case_ "hotfix-$jn-splices-an-event-field" bad "hotfix job $jn splices an expression" "$J['$jn']['steps'].append({'run': 'echo \${{ github.event.inputs.x }}'})"
done
case_ no-hotfix-concurrency        bad "no concurrency group serialises the hotfix starts" "d.pop('concurrency', None); hit($J[j].pop('concurrency', None) or True for j in ('hotfix-check', 'sign-tag', 'cut'))"
case_ hotfix-concurrency-cancels   bad "cancels the run in progress" "ts = [o for o in [d, $J['hotfix-check'], $J['sign-tag'], $J['cut']] if 'concurrency' in o]; hit(o.__setitem__('concurrency', {'group': o['concurrency'] if isinstance(o['concurrency'], str) else o['concurrency']['group'], 'cancel-in-progress': 'true'}) for o in ts)"
case_ hotfix-concurrency-no-group  bad "missing its group" "ts = [o for o in [d, $J['hotfix-check'], $J['sign-tag'], $J['cut']] if 'concurrency' in o]; hit(o.__setitem__('concurrency', {'cancel-in-progress': 'false'}) for o in ts)"
case_ hotfix-concurrency-only-on-one bad "no concurrency group serialises the hotfix starts" "c = d.pop('concurrency', None) or $J['cut'].get('concurrency') or $HC.get('concurrency'); $HC['concurrency'] = c; $ST.pop('concurrency', None); $CU.pop('concurrency', None); assert c"

# ---- REQ-REL-018-AC2: hotfix-check ----
case_ hotfix-check-needs-something bad "hotfix-check needs" "$HC['needs'] = 'sign-tag'"
for p in "contents: 'write'" "checks: 'write'" "packages: 'write'" "id-token: 'write'" "issues: 'write'"; do
  k=${p%%:*}; v=${p#*: }
  case_ "hotfix-check-permission-$k-$v" bad "hotfix-check does not hold exactly contents read, checks read and packages read" "$HC['permissions']['$k'] = $v"
done
for k in contents checks packages; do
  case_ "hotfix-check-permission-$k-gone" bad "hotfix-check does not hold exactly contents read, checks read and packages read" "$HC['permissions'].pop('$k')"
done
case_ hotfix-check-environment     bad "hotfix-check is in an environment" "$HC['environment'] = 'agent'"
case_ hotfix-check-secret          bad "hotfix-check is in an environment, holds an identity token or names a secret" "$HC['steps'][-1].setdefault('env', {})['K'] = \"\${{ secrets.OTHER }}\""
case_ hotfix-check-app-token-as-gh-token bad "GH_TOKEN is not the run's own github.token" "hit(s['env'].__setitem__('GH_TOKEN', \"\${{ steps.t.outputs.token }}\") for s in $HC['steps'] if 'GH_TOKEN' in (s.get('env') or {}))"
case_ hotfix-check-shallow-checkout bad "hotfix-check: the first step is not the checkout" "$HC['steps'][0]['with']['fetch-depth'] = '1'"
case_ hotfix-check-no-fetch-depth  bad "hotfix-check: the first step is not the checkout" "$HC['steps'][0]['with'].pop('fetch-depth')"
case_ hotfix-check-keeps-credentials bad "hotfix-check: the first step is not the checkout" "$HC['steps'][0]['with'].pop('persist-credentials')"
case_ hotfix-check-no-verify-step  bad "hotfix-check does not run bin/release-tag-verify.sh in exactly one step" "$HC['steps'] = [s for s in $HC['steps'] if 'release-tag-verify' not in s.get('run', '')]"
case_ hotfix-check-verify-without-hotfix-flag bad "does not run bin/release-tag-verify.sh --hotfix" "hit(s.__setitem__('run', s['run'].replace('--hotfix', '')) for s in $HC['steps'] if 'release-tag-verify' in s.get('run', ''))"
case_ hotfix-check-branch-spliced  bad "splices the branch name into a script" "hit(s.__setitem__('run', 'bash bin/release-tag-verify.sh --hotfix \"\${{ inputs.' + list(d['on']['workflow_dispatch']['inputs'])[0] + ' }}\"') for s in $HC['steps'] if 'release-tag-verify' in s.get('run', ''))"
case_ hotfix-check-branch-spliced-event bad "splices the branch name into a script" "hit(s.__setitem__('run', 'bash bin/release-tag-verify.sh --hotfix \"\${{ github.event.inputs.' + list(d['on']['workflow_dispatch']['inputs'])[0] + ' }}\"') for s in $HC['steps'] if 'release-tag-verify' in s.get('run', ''))"
case_ hotfix-check-branch-not-from-input bad "is not set, in the env of that step, from the workflow_dispatch input" "hit(s.__setitem__('env', {k: (v if k in ('GH_TOKEN', 'GITHUB_REPOSITORY') else 'hotfix/fixed') for k, v in s['env'].items()}) for s in $HC['steps'] if 'release-tag-verify' in s.get('run', ''))"
case_ hotfix-check-no-upload       bad "does not upload the directory tag-request" "$HC['steps'] = [s for s in $HC['steps'] if 'upload-artifact' not in str(s.get('uses'))]"
case_ hotfix-check-uploads-wrong-path bad "does not upload the directory tag-request" "hit(s['with'].__setitem__('path', 'candidate.json') for s in $HC['steps'] if 'upload-artifact' in str(s.get('uses')))"

# ---- REQ-REL-018-AC3: sign-tag and cut ----
case_ sign-tag-needs-more          bad "sign-tag does not need exactly hotfix-check" "$ST['needs'] = ['hotfix-check', 'verify']"
case_ sign-tag-needs-nothing       bad "sign-tag does not need exactly hotfix-check" "$ST.pop('needs')"
case_ sign-tag-no-environment      bad "sign-tag is not in the environment sign" "$ST.pop('environment')"
case_ sign-tag-environment-agent   bad "sign-tag is not in the environment sign" "$ST['environment'] = 'agent'"
case_ sign-tag-no-id-token         bad "sign-tag does not hold exactly contents read and id-token write" "$ST['permissions'].pop('id-token')"
case_ sign-tag-contents-write      bad "sign-tag does not hold exactly contents read and id-token write" "$ST['permissions']['contents'] = 'write'"
case_ sign-tag-packages-write      bad "sign-tag does not hold exactly contents read and id-token write" "$ST['permissions']['packages'] = 'write'"
for k in AWS_ROLE_ARN AWS_REGION RELEASE_KMS_KEY_REF; do
  case_ "sign-tag-env-$k-gone"     bad "sign-tag does not carry exactly the three KMS federation literals" "hit(s['env'].pop('$k') for s in [s for s in $ST['steps'] if 'tag-sign-kms' in s.get('run', '')])"
done
case_ sign-tag-env-extra           bad "sign-tag does not carry exactly the three KMS federation literals" "hit(s['env'].__setitem__('X', 'y') for s in [s for s in $ST['steps'] if 'tag-sign-kms' in s.get('run', '')])"
case_ sign-tag-env-from-secret     bad "sign-tag does not carry exactly the three KMS federation literals" "hit(s['env'].__setitem__('AWS_ROLE_ARN', \"\${{ secrets.ROLE }}\") for s in [s for s in $ST['steps'] if 'tag-sign-kms' in s.get('run', '')])"
case_ sign-tag-env-at-job-level    bad "sign-tag does not carry exactly the three KMS federation literals" "$ST['env'] = {'AWS_ROLE_ARN': 'x'}"
case_ sign-tag-env-on-another-step bad "a step of sign-tag other than the KMS step carries a KMS federation literal" "$ST['steps'][0]['env'] = {'AWS_REGION': 'x'}"
for sc in "tag-sign-prepare.sh" "tag-sign-kms.sh"; do
  case_ "sign-tag-no-$sc"          bad "sign-tag does not run bin/$sc" "hit(s.__setitem__('run', s['run'].replace('bin/$sc', 'true')) for s in $ST['steps'] if '$sc' in s.get('run', ''))"
done
case_ sign-tag-no-assemble         bad "sign-tag does not run bin/tag-sign.py assemble" "hit(s.__setitem__('run', s['run'].replace('assemble', 'prepare')) for s in $ST['steps'] if 'tag-sign.py' in s.get('run', ''))"
case_ sign-tag-no-tag-request      bad "sign-tag does not download the artifact tag-request" "$ST['steps'] = [s for s in $ST['steps'] if 'download-artifact' not in str(s.get('uses'))]"
case_ sign-tag-uploads-nothing     bad "sign-tag uploads nothing" "$ST['steps'] = [s for s in $ST['steps'] if 'upload-artifact' not in str(s.get('uses'))]"
case_ sign-tag-pushes              bad "sign-tag pushes, tags or holds a token or a secret" "$ST['steps'].append({'run': 'git push origin HEAD'})"
case_ sign-tag-token               bad "sign-tag pushes, tags or holds a token or a secret" "$ST['steps'][-1].setdefault('env', {})['GH_TOKEN'] = \"\${{ github.token }}\""
case_ sign-tag-secret              bad "sign-tag pushes, tags or holds a token or a secret" "$ST['steps'][-1].setdefault('env', {})['K'] = \"\${{ secrets.OTHER }}\""
for jn in verify merge release sign-check cut hotfix-check; do
  case_ "tag-signing-in-$jn"       bad "sign-tag is the only job that signs a tag" "$J['$jn']['steps'].append({'run': 'bash bin/tag-sign-kms.sh'})"
done
case_ cut-needs-only-check         bad "cut does not need exactly hotfix-check and sign-tag" "$CU['needs'] = ['hotfix-check']"
case_ cut-needs-only-sign-tag      bad "cut does not need exactly hotfix-check and sign-tag" "$CU['needs'] = ['sign-tag']"
case_ cut-needs-more               bad "cut does not need exactly hotfix-check and sign-tag" "$CU['needs'] = ['hotfix-check', 'sign-tag', 'verify']"
case_ cut-no-environment           bad "cut is not in the environment agent" "$CU.pop('environment')"
case_ cut-environment-sign         bad "cut is not in the environment agent" "$CU['environment'] = 'sign'"
case_ cut-contents-write           bad "cut does not hold exactly contents read" "$CU['permissions']['contents'] = 'write'"
case_ cut-id-token                 bad "cut holds a key, an identity token or a registry credential" "$CU['permissions']['id-token'] = 'write'"
case_ cut-packages                 bad "cut holds a key, an identity token or a registry credential" "$CU['permissions']['packages'] = 'write'"
case_ cut-aws-role                 bad "cut holds a key, an identity token or a registry credential" "$CU['steps'][-1].setdefault('env', {})['AWS_ROLE_ARN'] = 'arn:aws:iam::1:role/x'"
case_ cut-job-env                  bad "cut has a job-level env" "$CU['env'] = {'X': 'y'}"
case_ cut-no-token-step            bad "cut does not mint the auditor App's token" "$CU['steps'] = [s for s in $CU['steps'] if 'create-github-app-token' not in str(s.get('uses'))]"
case_ cut-token-pull-requests      bad "the App token of cut is not for contents write alone" "hit(s['with'].__setitem__('permission-pull-requests', 'write') for s in $CU['steps'] if 'create-github-app-token' in str(s.get('uses')))"
case_ cut-token-workflows          bad "the App token of cut is not for contents write alone" "hit(s['with'].__setitem__('permission-workflows', 'write') for s in $CU['steps'] if 'create-github-app-token' in str(s.get('uses')))"
case_ cut-token-no-permission      bad "the App token of cut is not for contents write alone" "hit(s['with'].pop('permission-contents') for s in $CU['steps'] if 'create-github-app-token' in str(s.get('uses')))"
case_ cut-token-all-repositories   bad "the App token of cut is not for this repository alone" "hit(s['with'].pop('repositories') for s in $CU['steps'] if 'create-github-app-token' in str(s.get('uses')))"
case_ cut-token-other-app          bad "the App token of cut is not made from the auditor App's secrets" "hit(s['with'].__setitem__('app-id', \"\${{ secrets.OTHER_APP_ID }}\") for s in $CU['steps'] if 'create-github-app-token' in str(s.get('uses')))"
case_ cut-other-secret             bad "a step of cut other than the token step names a secret" "$CU['steps'][-1].setdefault('env', {})['K'] = \"\${{ secrets.OTHER }}\""
case_ cut-no-downloads             bad "cut does not download the tag request" "$CU['steps'] = [s for s in $CU['steps'] if 'download-artifact' not in str(s.get('uses'))]"
case_ cut-ignores-requested-commit bad "cut does not read tag-request/tag and tag-request/commit" "hit(s.__setitem__('run', s['run'].replace('tag-request/commit', 'tag-request/time')) for s in $CU['steps'] if 'tag-request/commit' in s.get('run', ''))"
case_ cut-ignores-requested-tag    bad "cut does not read tag-request/tag and tag-request/commit" "hit(s.__setitem__('run', s['run'].replace('tag-request/tag', 'tag-request/notes.md')) for s in $CU['steps'] if 'tag-request/tag' in s.get('run', ''))"
case_ cut-no-signer-check          bad "cut does not verify the tag object against .github/policy/release_tag_signer" "hit(s.__setitem__('run', s['run'].replace('release_tag_signer', 'allowed_signers')) for s in $CU['steps'] if 'release_tag_signer' in s.get('run', ''))"
case_ cut-pushes-first             bad "cut pushes before it verifies" "$CU['steps'].insert(1, {'run': 'git push origin HEAD:refs/tags/x'})"
case_ cut-no-push                  bad "cut does not push the tag" "hit(s.__setitem__('run', s['run'].replace('git push', 'git show-ref')) for s in $CU['steps'] if 'git push' in s.get('run', ''))"
case_ cut-force-push               bad "cut force-pushes, re-runs or deletes something other than" "hit(s.__setitem__('run', s['run'].replace('git push', 'git push --force')) for s in $CU['steps'] if 'git push' in s.get('run', ''))"
case_ cut-checks-out-branch        bad "hotfix job cut checks out" "hit(s.setdefault('with', {}).__setitem__('ref', 'refs/heads/hotfix/x') for s in $CU['steps'] if 'actions/checkout@' in str(s.get('uses')))"

# ---- REQ-REL-017-AC11 (amended by REQ-REL-018-AC3): who holds the identity token and who is in the environment sign ----
case_ other-job-in-sign-environment bad "is in the environment sign, which only sign and sign-check carry" "$CU['environment'] = 'sign'"
case_ cut-names-the-kms-role       bad "names AWS_ROLE_ARN: only the sign jobs carry the KMS federation" "$CU['steps'][-1].setdefault('env', {})['AWS_ROLE_ARN'] = 'x'"
case_ hotfix-check-id-token        bad "the jobs holding id-token are" "$HC['permissions']['id-token'] = 'write'"
case_ merge-holds-id-token         bad "the jobs holding id-token are" "$J['merge']['permissions']['id-token'] = 'write'"

# ---- REQ-REL-018-AC10: verify on a tag push only, merge by the hotfix script for a hotfix release ----
case_ verify-runs-on-dispatch      bad "verify does not carry inputs.mode != 'snapshot' and github.event_name == 'push'" "$J['verify']['if'] = \"\${{ inputs.mode != 'snapshot' }}\""
case_ verify-runs-on-dispatch-always bad "verify does not carry inputs.mode != 'snapshot' and github.event_name == 'push'" "$J['verify']['if'] = \"\${{ inputs.mode != 'snapshot' && github.event_name != 'push' }}\""
MG="$J['merge']"
case_ merge-no-hotfix-step         bad "merge does not run bin/release-merge-hotfix.sh in exactly one step" "$MG['steps'] = [s for s in $MG['steps'] if 'release-merge-hotfix' not in s.get('run', '')]"
case_ merge-hotfix-step-twice      bad "merge does not run bin/release-merge-hotfix.sh in exactly one step" "$MG['steps'].append(dict([s for s in $MG['steps'] if 'release-merge-hotfix' in s.get('run', '')][0]))"
case_ merge-no-if-else             bad "merge: the step does not choose" "hit(s.__setitem__('run', s['run'].replace('else', 'elif true; then')) for s in [s for s in $MG['steps'] if 'release-merge-hotfix' in s.get('run', '')])"
case_ merge-hotfix-without-commit  bad "the then-branch does not run exactly bin/release-merge-hotfix.sh" "hit(s.__setitem__('run', s['run'].replace('release-merge-hotfix.sh \"\$COMMIT\"', 'release-merge-hotfix.sh')) for s in [s for s in $MG['steps'] if 'release-merge-hotfix' in s.get('run', '')])"
case_ merge-condition-not-output   bad "merge: the condition is not [ -n" 'sub_run("merge", "-n " + chr(34) + chr(36) + "HOTFIX", "-n " + chr(34) + chr(36) + "COMMIT")'
case_ merge-hotfix-in-else-too     bad "the else-branch is not the release path" "hit(s.__setitem__('run', s['run'].replace('else', 'else\\n bash bin/release-merge-hotfix.sh \"\$COMMIT\"')) for s in [s for s in $MG['steps'] if 'release-merge-hotfix' in s.get('run', '')])"
case_ merge-release-in-then-too    bad "the then-branch does not run exactly" "hit(s.__setitem__('run', s['run'].replace('then', 'then\\n bash bin/release-merge.sh main \"\$COMMIT\" incoming x', 1)) for s in [s for s in $MG['steps'] if 'release-merge-hotfix' in s.get('run', '')])"
case_ merge-else-one-call-only     bad "the else-branch is not the release path" "hit(s.__setitem__('run', s['run'].replace('bash bin/release-merge.sh develop', 'echo develop')) for s in [s for s in $MG['steps'] if 'release-merge-hotfix' in s.get('run', '')])"
case_ merge-commit-not-tagged      bad "COMMIT in the env of the merge step is not the tagged commit" "hit(s['env'].__setitem__('COMMIT', 'abcdef') for s in [s for s in $MG['steps'] if 'release-merge-hotfix' in s.get('run', '')])"
# ---- REQ-REL-018-AC11 (REQ-REL-017-AC16 for the hotfix start): release-failed opens the issue for a failed hotfix start too ----
for jn in hotfix-check sign-tag cut; do
  case_ "release-failed-needs-$jn"  bad "release-failed must need every job of the tag path and the three hotfix jobs" "$J['release-failed']['needs'] = [n for n in $J['release-failed']['needs'] if n != '$jn']"
done
case_ release-failed-not-on-dispatch bad "release-failed does not run after a failed hotfix start" "$J['release-failed']['if'] = $J['release-failed']['if'].replace(\"|| github.event_name == 'workflow_dispatch'\", '')"
case_ release-failed-writes-more   bad "release-failed does not hold exactly contents read and issues write" "$J['release-failed']['permissions']['contents'] = 'write'"

case_ merge-no-hotfix-env          bad "HOTFIX in the env of the merge step is not needs.verify.outputs.hotfix" 'hit(s["env"].pop("HOTFIX") for s in d["jobs"]["merge"]["steps"] if "release-merge-hotfix" in s.get("run", ""))'
case_ merge-hotfix-env-literal     bad "HOTFIX in the env of the merge step is not needs.verify.outputs.hotfix" 'hit(s["env"].__setitem__("HOTFIX", "hotfix/x") for s in d["jobs"]["merge"]["steps"] if "release-merge-hotfix" in s.get("run", ""))'
case_ merge-hotfix-env-other-job   bad "HOTFIX in the env of the merge step is not needs.verify.outputs.hotfix" 'hit(s["env"].__setitem__("HOTFIX", "${{ needs.release.outputs.hotfix }}") for s in d["jobs"]["merge"]["steps"] if "release-merge-hotfix" in s.get("run", ""))'
case_ merge-reads-for-each-ref     bad "merge reads branch tips" 'sub_run("merge", "bin/release-merge-hotfix.sh", "git for-each-ref refs/remotes/origin/hotfix; bin/release-merge-hotfix.sh")'
case_ merge-reads-points-at        bad "merge reads branch tips" 'sub_run("merge", "bin/release-merge-hotfix.sh", "git branch -r --points-at x; bin/release-merge-hotfix.sh")'
case_ merge-reads-origin-hotfix    bad "merge reads branch tips" 'sub_run("merge", "bin/release-merge-hotfix.sh", "git rev-parse origin/hotfix/x; bin/release-merge-hotfix.sh")'
# ---- REQ-REL-018-AC10: verify's job output hotfix ----
case_ verify-no-hotfix-output      bad "verify has no job output hotfix" 'd["jobs"]["verify"].pop("outputs")'
case_ verify-output-literal        bad "verify's job output hotfix does not come from" 'd["jobs"]["verify"]["outputs"]["hotfix"] = "hotfix/x"'
case_ verify-output-unknown-step   bad "verify's job output hotfix does not come from" 'd["jobs"]["verify"]["outputs"]["hotfix"] = "${{ steps.nope.outputs.hotfix }}"'
case_ verify-output-always-set     bad 'does not set hotfix through $GITHUB_OUTPUT from the file ./hotfix only when that file exists' 'hit(s.__setitem__("run", "echo \"hotfix=$(cat hotfix)\" >> \"$GITHUB_OUTPUT\"\n") for s in d["jobs"]["verify"]["steps"] if "GITHUB_OUTPUT" in s.get("run", ""))'
case_ verify-step-sets-nothing     bad 'does not set hotfix through $GITHUB_OUTPUT from the file ./hotfix only when that file exists' 'hit(s.__setitem__("run", "true\n") for s in d["jobs"]["verify"]["steps"] if "GITHUB_OUTPUT" in s.get("run", ""))'
# ---- REQ-REL-018-AC12: cut holds the whole history and the requested commit before it pushes ----
case_ cut-shallow-checkout         bad "cut: the checkout does not fetch the whole history" 'hit(s["with"].pop("fetch-depth", None) is None or s["with"].pop("fetch-depth", None) for s in d["jobs"]["cut"]["steps"] if "actions/checkout@" in str(s.get("uses")))'
case_ cut-shallow-depth-one        bad "cut: the checkout does not fetch the whole history" 'hit(s["with"].__setitem__("fetch-depth", "1") for s in d["jobs"]["cut"]["steps"] if "actions/checkout@" in str(s.get("uses")))'
case_ cut-no-commit-fetch          bad "cut does not fetch the commit of tag-request/commit" 'drop_lines("cut", "git fetch")'
case_ cut-fetches-main-only        bad "cut does not fetch the commit of tag-request/commit" 'sub_run("cut", "git fetch", "git fetch -q origin main #")'
case_ cut-fetch-after-push         bad "cut does not fetch the commit of tag-request/commit" 'to_end("cut", "git fetch")'
# ---- REQ-REL-018-AC13: cut replaces a stale tag and a draft release of it ----
case_ cut-no-ls-remote             bad "cut does not delete a stale remote tag before the push, only when git ls-remote --tags shows it" 'drop_lines("cut", "git ls-remote")'
case_ cut-no-tag-delete            bad "cut does not delete a stale remote tag before the push" 'drop_lines("cut", ":refs/tags")'
case_ cut-tag-delete-after-push    bad "cut does not delete a stale remote tag before the push" 'to_end("cut", ":refs/tags")'
case_ cut-no-draft-list            bad "cut does not delete a draft release of the tag before the push" 'drop_lines("cut", "gh release list")'
case_ cut-no-draft-delete          bad "cut does not delete a draft release of the tag before the push" 'drop_lines("cut", "gh release delete")'
case_ cut-draft-delete-after-push  bad "cut does not delete a draft release of the tag before the push" 'to_end("cut", "gh release delete")'
case_ cut-draft-not-asked          bad "cut does not delete a draft release of the tag before the push, only when gh release list --json tagName,isDraft shows a draft" 'sub_run("cut", "isDraft", "isPrerelease")'
case_ cut-deletes-a-branch         bad "cut force-pushes, re-runs or deletes something other than" 'd["jobs"]["cut"]["steps"][-1]["run"] = d["jobs"]["cut"]["steps"][-1]["run"] + "\ngit push origin :refs/heads/develop\n"'
case_ cut-delete-other-token       bad "cut: a step that pushes or deletes does not hold the App token" 'hit(s.setdefault("env", {}).__setitem__("GH_TOKEN", "${{ github.token }}") for s in d["jobs"]["cut"]["steps"] if "gh release delete" in s.get("run", ""))'
case_ cut-push-other-token         bad "cut: a step that pushes or deletes does not hold the App token" 'hit(s.setdefault("env", {}).__setitem__("GH_TOKEN", "${{ github.token }}") for s in d["jobs"]["cut"]["steps"] if "git push" in s.get("run", ""))'
case_ cut-delete-before-verify     bad "cut pushes before it verifies" 'd["jobs"]["cut"]["steps"].insert(1, {"run": "git push origin :refs/tags/x"})'
# ---- REQ-REL-018-AC11: what release-failed says about starting the hotfix again ----
case_ failed-hotfix-says-no-retry  bad "the hotfix issue of release-failed still says 'no retry'" 'sub_run("release-failed", "--body \"", "--body \"This is abandoned (no retry). ")'
case_ failed-hotfix-says-once-fixed bad "still says 'once the cause is fixed'" 'sub_run("release-failed", "--body \"", "--body \"Start it again once the cause is fixed. ")'
case_ failed-hotfix-no-main        bad "the hotfix issue of release-failed does not say by running Release on main" 'sub_run("release-failed", "Release on main", "Release")'
case_ failed-hotfix-no-same-branch bad "the hotfix issue of release-failed does not say with the same branch" 'sub_run("release-failed", "same branch", "branch")'
case_ failed-hotfix-no-replace     bad "does not say that the start replaces the unreleased tag and its draft release" 'sub_run("release-failed", "replace", "keep")'
case_ failed-tag-run-no-sentence   bad "tag-run issue of release-failed lacks the sentence" 'sub_run("release-failed", "not replaced", "kept")'
case_ failed-tag-run-no-hotfix-branch bad "tag-run issue of release-failed lacks the sentence" 'sub_run("release-failed", "hotfix branch", "branch")'

python3 "$work/runner.py" "$root" "$work"
read -r batch_pass batch_fail < "$work/counts"
pass=$((pass + batch_pass)); failn=$((failn + batch_fail))
echo "release-workflow-wiring: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
