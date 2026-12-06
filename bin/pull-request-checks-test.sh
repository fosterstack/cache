#!/usr/bin/env bash
# proves: REQ-REL-016-AC1, REQ-REL-016-AC2, REQ-REL-016-AC3
# No job runs on the pull_request event at all (no workflow handles Dependabot any more); ci.yml (the job ci per chip, and the job candidate that scans and pushes) runs on every push, and a pull request is checked by the push run of its latest commit (v0.4;
# before it, six checks ran on the pull request itself, owner Nov 17 2026). Read from the PARSED workflow files:
#   AC1  the jobs that run on the pull_request event (a workflow's `on:` keys and each job's `if` and `needs` decide) are
#        none (no workflow other than ci.yml runs on pull requests, and ci.yml runs on push alone; scan.yml is gone); every job of ci.yml
#        runs on push; the suites and acceptance.yml are called or run
#        only by full-suite.yml, which has no pull_request or push trigger; supply-chain.yml has no job on a pull request or a push.
#   AC2  supply-chain.yml (the daily audit) has no push, pull_request, pull_request_target or workflow_run trigger: the
#        pin-age pull-request scan was deleted. The chain has no dependency-review job.
#   AC3  required-checks.json lists ci (amd64), ci (arm64) and candidate, each scoped to push, and none of the six old contexts, nor scan or reproducibility.
# (marker-gate, the old pull-request job of ci.yml, is deleted.)
# The real files must pass and each mutated copy must be caught.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export PRC_ROOT="$root" PRC_WORK="$work"
python3 - <<'PY'
import copy, glob, json, os, re, shutil, subprocess, sys, yaml

root, work = os.environ["PRC_ROOT"], os.environ["PRC_WORK"]
WF = os.path.join(root, ".github/workflows")
passed = failed = 0


def check(name, ok, got=""):
    global passed, failed
    if ok:
        passed += 1; print("PASS", name)
    else:
        failed += 1; print("FAIL", name, "->", got)


def load(path): return yaml.load(open(path), Loader=yaml.BaseLoader)


def workflows(d):
    return {os.path.basename(p): load(p) for p in sorted(glob.glob(os.path.join(d, "*.yml")))}


# ---- a small evaluator of a job's `if`: True, False, or None (unknown: the job may run) --------------------------------
TOK = re.compile(r"\s*(==|!=|&&|\|\||!|\(|\)|,|'[^']*'|[A-Za-z_][\w.\-\[\]*]*|\d+)")
STATUS = {"always": True, "success": True, "failure": False, "cancelled": False}


def evaluate(cond, event):
    if cond is None:
        return True
    s = str(cond).strip()
    m = re.fullmatch(r"\$\{\{(.*)\}\}", s, re.S)
    s = m.group(1) if m else s
    toks, pos = [], 0
    while pos < len(s.rstrip()):
        m = TOK.match(s, pos)
        if not m:
            return None
        toks.append(m.group(1)); pos = m.end()
    i = 0

    def peek(): return toks[i] if i < len(toks) else None

    def take():
        nonlocal i
        i += 1; return toks[i - 1]

    def p_or():
        v = p_and()
        while peek() == "||":
            take(); r = p_and()
            v = True if (v is True or r is True) else (None if (v is None or r is None) else False)
        return v

    def p_and():
        v = p_not()
        while peek() == "&&":
            take(); r = p_not()
            v = False if (v is False or r is False) else (None if (v is None or r is None) else True)
        return v

    def p_not():
        if peek() == "!":
            take(); v = p_not()
            return None if v is None else (not v)
        return p_cmp()

    def p_cmp():
        a = p_atom()
        if peek() in ("==", "!="):
            op = take(); b = p_atom()
            if a is None or b is None:
                return None
            return (a == b) if op == "==" else (a != b)
        return a

    def p_atom():
        t = take()
        if t == "(":
            v = p_or(); take(); return v
        if t.startswith("'"):
            return t[1:-1]
        if t in ("true", "false"):
            return t == "true"
        if t == "github.event_name":
            return event
        if peek() == "(":
            take()
            while peek() != ")":
                take()
            take()
            return STATUS.get(t) if t in STATUS else None
        return None
    try:
        v = p_or()
    except (IndexError, ValueError):
        return None
    return v if v is None or isinstance(v, bool) else bool(v)


def events_of(w):
    on = w.get("on")
    return set(on) if isinstance(on, (dict, list)) else {on}


def runs_on(w, event):
    """job ids of workflow w that run for `event`: the trigger exists, the job's own `if` is not false, every need ran."""
    if event not in events_of(w):
        return set()
    jobs, ran, todo = w.get("jobs") or {}, set(), True
    while todo:
        todo = False
        for jid, j in jobs.items():
            if jid in ran:
                continue
            cond = j.get("if")
            ignores_needs = re.search(r"always\(\)|cancelled\(\)|failure\(\)", str(cond or ""))
            needs = j.get("needs") or []
            needs = [needs] if isinstance(needs, str) else needs
            if evaluate(cond, event) is not False and (ignores_needs or all(n in ran for n in needs)):
                ran.add(jid); todo = True
    return ran


def pr_jobs(wfs):
    out = set()
    for f, w in wfs.items():
        for ev in ("pull_request", "pull_request_target"):
            out |= {f"{f}:{j}" for j in runs_on(w, ev)}
    return out


def closure(w, jid):
    seen, stack = set(), [jid]
    while stack:
        n = stack.pop()
        needs = (w["jobs"].get(n) or {}).get("needs") or []
        for m in ([needs] if isinstance(needs, str) else needs):
            if m not in seen:
                seen.add(m); stack.append(m)
    return seen


SIX = set()   # no check is left on a pull request itself: the push run of its latest commit satisfies it
SIX_NAMES = set()
CI_NAMES = {"ci (amd64)", "ci (arm64)", "candidate"}   # the checks of ci.yml: the job ci, one per chip, and the job candidate
UNTOUCHED = set()   # dependabot-auto-merge.yml is deleted: Dependabot pull requests are lane work, no workflow runs on pull_request
CHAIN_PR = set()


def judge_ac1(wfs):
    bad = []
    if "scan.yml" in wfs:
        bad.append("scan.yml exists: its jobs are in ci.yml")
    wanted = SIX | UNTOUCHED | CHAIN_PR
    got = pr_jobs(wfs)
    if got - wanted:
        bad.append("jobs that run on a pull request and should not: %s" % sorted(got - wanted))
    if wanted - got:
        bad.append("jobs that no longer run on a pull request: %s" % sorted(wanted - got))
    if wfs["ci.yml"]["jobs"]["ci"].get("name") != "ci (${{ matrix.chip }})":
        bad.append("the job ci does not have the check names ci (amd64) and ci (arm64)")
    if "codeql.yml" in wfs:
        bad.append("codeql.yml exists: its job is a step of ci")
    if wfs["ci.yml"]["jobs"].get("candidate", {}).get("name") != "candidate":
        bad.append("the job candidate does not have the check name candidate")
    # the checks that left the pull request still run on push to main (and so on the exact tagged commit)
    for f in ("ci.yml",):   # acceptance.yml is called by another workflow only (REQ-REL-014-AC1), so it has no push run
        lost = set(wfs[f]["jobs"]) - runs_on(wfs[f], "push")
        if lost:
            bad.append("%s jobs that no longer run on push to main: %s" % (f, sorted(lost)))
    fs = events_of(wfs["full-suite.yml"])
    if fs & {"push", "pull_request"}:
        bad.append("full-suite.yml has a push or pull_request trigger: %s" % sorted(fs))
    if events_of(wfs["acceptance.yml"]) != {"workflow_call"}:
        bad.append("acceptance.yml is not callable alone: %s" % sorted(events_of(wfs["acceptance.yml"])))
    return bad


def judge_ac2(wfs):
    bad = []
    sc = wfs["supply-chain.yml"]
    for ev in ("push", "pull_request", "pull_request_target", "workflow_run"):
        if ev in events_of(sc):
            bad.append("supply-chain.yml still has the %s trigger" % ev)
    if "pin-age" in (sc.get("jobs") or {}):
        bad.append("supply-chain.yml still has the pin-age job")
    if "dependency-review" in wfs["ci.yml"]["jobs"]:       # the chain has no such job (the base never had it)
        bad.append("ci.yml has a dependency-review job: this test reads none")
    return bad


# ---- mutated copies of the real workflows ------------------------------------------------------------------------------
def mutated(fname, edit):
    d = os.path.join(work, "wf%d" % (passed + failed)); shutil.copytree(WF, d)
    w = load(os.path.join(d, fname))
    exec(edit, {"d": w, "J": w.get("jobs")})
    yaml.safe_dump(w, open(os.path.join(d, fname), "w"), sort_keys=False)
    return workflows(d)


real = workflows(WF)
NOPR = "github.event_name != 'pull_request'"
# the evaluator itself
for cond, ev, want in [(None, "pull_request", True), ("${{ github.event_name != 'pull_request' }}", "pull_request", False),
                       ("${{ github.event_name != 'pull_request' }}", "push", True), ("github.event_name == 'pull_request'", "push", False),
                       ("always()", "pull_request", True), ("${{ vars.X == 'true' && github.event_name == 'push' }}", "pull_request", False),
                       ("github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'", "pull_request", False),
                       ("!cancelled() && github.event_name == 'push'", "push", True), ("inputs.x != ''", "push", None)]:
    check("evaluator: %s on %s -> %s" % (cond, ev, want), evaluate(cond, ev) is want, evaluate(cond, ev))

# AC1
bad = judge_ac1(real)
check("AC1 the real workflows: the pull_request job list is empty (no workflow runs on a pull request)", not bad, "; ".join(bad))
for name, f, edit, want_bad in [
    ("ci-on-pull-request", "ci.yml", "d['on']['pull_request'] = ''", True),
    ("ci-job-pull-request-only", "ci.yml", "J['ci']['if'] = \"${{ github.event_name == 'pull_request' }}\"", True),
    ("ci-skipped-on-push", "ci.yml", "J['ci']['if'] = \"github.event_name != 'push'\"", True),
    ("ci-renamed", "ci.yml", "J['ci']['name'] = 'ci'", True),
    ("candidate-skipped-on-push", "ci.yml", "J['candidate']['if'] = \"github.event_name != 'push'\"", True),
    ("candidate-on-pull-request-only", "ci.yml", "J['candidate']['if'] = \"${{ github.event_name == 'pull_request' }}\"", True),
    ("full-suite-on-pull-request", "full-suite.yml", "d['on']['pull_request'] = ''", True),
    ("full-suite-on-push", "full-suite.yml", "d['on']['push'] = {'branches': ['main']}", True),
    ("acceptance-on-push", "acceptance.yml", "d['on']['push'] = {'branches': ['main']}", True),
    ("acceptance-on-pull-request", "acceptance.yml", "d['on']['pull_request'] = ''", True),
    ("supply-chain-on-pull-request", "supply-chain.yml", "d['on']['pull_request'] = {}; J['daily-audit'].pop('if')", True),
]:
    got = judge_ac1(mutated(f, edit))
    check("AC1 mutant %s is caught" % name, bool(got) == want_bad, got)

d = os.path.join(work, "wf-scan-back"); shutil.copytree(WF, d)
open(os.path.join(d, "scan.yml"), "w").write("on:\n  pull_request:\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    steps: []\n")
check("AC1 mutant a scan.yml that is back is caught", bool(judge_ac1(workflows(d))), "accepted")

# AC2
bad = judge_ac2(real)
check("AC2 the real workflows: supply-chain.yml has no pull-request or push trigger and ci.yml has no dependency-review job", not bad, "; ".join(bad))
for name, f, edit in [
    ("pull-request-trigger-back", "supply-chain.yml", "d['on']['pull_request'] = {}"),
    ("push-trigger-back", "supply-chain.yml", "d['on']['push'] = {'branches': ['main']}"),
    ("pin-age-job-back", "supply-chain.yml", "J['pin-age'] = J['daily-audit']"),
    ("dependency-review-job-added", "ci.yml", "J['dependency-review'] = J['ci']"),
]:
    got = judge_ac2(mutated(f, edit))
    check("AC2 mutant %s is caught" % name, bool(got), got)

# AC3: the policy file
POL = os.path.join(root, ".github/policy")
req = json.load(open(os.path.join(POL, "required-checks.json")))["required_checks"]
for ctx in ("ci (amd64)", "ci (arm64)", "candidate"):
    ents = [c for c in req if c["context"] == ctx]
    check("AC3 %s is listed once, scope push, Actions app" % ctx, ents == [{"context": ctx, "integration_id": 15368, "scope": "push"}], ents)

listed = {c["context"] for c in req}
check("AC3 both ci checks and candidate are on required-checks.json, and nothing else", listed == CI_NAMES, sorted(listed ^ CI_NAMES))
OLD = {"test", "lint", "govulncheck", "analyze (go)", "fips140-only", "allowlist", "requirements", "go-exact-pins", "scan", "reproducibility"}
check("AC3 none of the old contexts is on required-checks.json", not (OLD & listed), sorted(OLD & listed))

print("pull-request-checks: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
PY
