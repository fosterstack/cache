#!/usr/bin/env bash
# proves: REQ-REL-014-AC1, REQ-REL-014-AC2, REQ-REL-014-AC3
# Pull requests run dependabot-auto-merge.yml alone (v0.4 part 2: scan.yml is gone); ci.yml (the job build, checks build (amd64) and build (arm64); the job candidate, check candidate; and the job ci, which needs both, checks ci (amd64) and ci (arm64)) runs on push to every
# branch only, so a pull request is checked by the push run of its latest commit (v0.4); every other job runs on push to main, on a
# schedule or in the release chain (REQ-REL-014-AC1); suite-list, suites and allowlist-chain are in full-suite.yml, on a schedule and dispatch only. supply-chain.yml has no pull_request trigger, no pin-age job and runs only its
# daily audit; required-checks.json has no pin-age entry (AC2) and no acceptance entry, and every check it scopes to push is produced by a
# job that runs on push (AC3). Reads the committed workflows and required-checks.json.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(python3 -I - "$root" <<'PY'
import glob, json, os, sys
import yaml
root = sys.argv[1]
wf = {os.path.basename(f): yaml.safe_load(open(f)) for f in glob.glob(root + "/.github/workflows/*.yml")}
results = []
def res(ok, label): results.append(("ok: " if ok else "FAIL: ") + label)

def triggers(d):
    on = d.get(True) if True in d else d.get("on")
    if isinstance(on, str): return {on: None}
    if isinstance(on, list): return {e: None for e in on}
    return on or {}

# An `if` is judged for one event name. Only comparisons of github.event_name are decided; every other atom (always(),
# !cancelled(), a field of the event) may be true, so the job may run. Parentheses are respected at the top level.
def split_top(expr, op):
    parts, depth, cur, i = [], 0, "", 0
    while i < len(expr):
        c = expr[i]
        depth += (c == "(") - (c == ")")
        if depth == 0 and expr.startswith(op, i):
            parts.append(cur); cur = ""; i += len(op); continue
        cur += c; i += 1
    return parts + [cur]
def wrapped(s):   # the first "(" closes at the very end
    depth = 0
    for i, c in enumerate(s):
        depth += (c == "(") - (c == ")")
        if depth == 0 and i < len(s) - 1: return False
    return True
def runs_on(cond, event):
    if cond is None: return True
    s = str(cond).strip()
    if s.startswith("${{") and s.endswith("}}"): s = s[3:-2].strip()
    return judge(s, event)
def judge(s, event):
    s = s.strip()
    while s.startswith("(") and s.endswith(")") and wrapped(s):
        s = s[1:-1].strip()
    ors = split_top(s, "||")
    if len(ors) > 1: return any(judge(p, event) for p in ors)
    ands = split_top(s, "&&")
    if len(ands) > 1: return all(judge(p, event) for p in ands)
    for op in ("==", "!="):
        pre = "github.event_name " + op + " '"
        if s.startswith(pre) and s.endswith("'"):
            return (s[len(pre):-1] == event) == (op == "==")
    return True


res(runs_on("github.event_name == 'push'", "pull_request") is False
    and runs_on("github.event_name == 'push'", "push") is True
    and runs_on("${{ always() && github.event_name == 'push' }}", "merge_group") is False
    and runs_on("github.event_name != 'pull_request' && github.event_name != 'merge_group'", "merge_group") is False
    and runs_on("github.event_name != 'pull_request' && github.event_name != 'merge_group'", "push") is True
    and runs_on("${{ always() }}", "pull_request") is True
    and runs_on("github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'", "pull_request") is False
    and runs_on("github.event_name == 'pull_request'", "merge_group") is False
    and runs_on("github.event_name == 'schedule' || (github.event_name == 'dispatch' && inputs.x == '')", "pull_request") is False
    and runs_on("(github.event_name == 'push') || always()", "pull_request") is True,
    "the condition reader decides event-name conditions and lets every other condition run (fixture)")


PR_EVENTS = ("pull_request", "merge_group", "pull_request_target")
def jobs_on(event):
    got = set()
    for f, d in wf.items():
        if event not in triggers(d): continue
        for k, jb in (d.get("jobs") or {}).items():
            if runs_on((jb or {}).get("if"), event): got.add(f + ":" + k)
    return got
def cond(f, j):   # a job's condition without a ${{ }} wrapper
    c = ((wf[f].get("jobs") or {}).get(j) or {}).get("if")
    if c is None: return None
    c = str(c).strip()
    return c[3:-2].strip() if c.startswith("${{") and c.endswith("}}") else c

# ---- REQ-REL-014-AC1: what runs on a pull request
OTHER = {"dependabot-auto-merge.yml:auto-merge"}
ALLOWED = OTHER   # no scan job on a pull request any more: the candidate job of ci.yml runs on push
on_pr = set().union(*(jobs_on(e) for e in PR_EVENTS))
res(on_pr == ALLOWED, "AC1: the jobs that run on pull_request, merge_group or pull_request_target are exactly the allowed ones "
    "(extra: %s; missing: %s)" % (sorted(on_pr - ALLOWED), sorted(ALLOWED - on_pr)))
res(not (on_pr - ALLOWED), "AC1: no other job runs on a pull request or the merge queue (%s)" % sorted(on_pr - ALLOWED)[:12])
res("scan.yml" not in wf, "AC1: scan.yml is gone (its jobs are in ci.yml)")
res(set(triggers(wf["ci.yml"])) == {"push"}, "AC1: ci.yml triggers on push alone (%s)" % sorted(triggers(wf["ci.yml"])))
res(list(wf["ci.yml"]["jobs"]) == ["build", "candidate", "ci"], "AC1: ci.yml has exactly the jobs build, candidate and ci (%s)" % sorted(wf["ci.yml"]["jobs"]))
res("codeql.yml" not in wf, "AC1: codeql.yml is gone (its job is a step of build)")

# the job candidate keeps its check name, runs on push, and is skipped for a push with no new commit
cand = wf["ci.yml"]["jobs"]["candidate"]
res(cand.get("name") == "candidate", "AC1: ci.yml candidate has the check name candidate (%r)" % cand.get("name"))
res(cond("ci.yml", "candidate") == "join(github.event.commits.*.id, '') != '' && github.ref_name != 'main'", "AC1: ci.yml candidate has the job-level if that skips a push with no new commit and main (%r)" % cond("ci.yml", "candidate"))
res(runs_on(cand.get("if"), "push") and "push" in triggers(wf["ci.yml"]) and (not runs_on(cand.get("if"), "pull_request") or "pull_request" not in triggers(wf["ci.yml"])), "AC1: ci.yml candidate runs on push and not on pull_request")

res(set(triggers(wf["acceptance.yml"])) == {"workflow_call"}, "AC1: acceptance.yml has only the workflow_call trigger (%s)" % sorted(triggers(wf["acceptance.yml"])))

# ---- jobs that run on push to main only: their job-level if is the one string, so they cannot run on a pull request
bj = wf["ci.yml"]["jobs"]["build"]
res(cond("ci.yml", "build") == "join(github.event.commits.*.id, '') != ''", "AC1: ci.yml build has the job-level if that skips a push with no new commit (%r)" % cond("ci.yml", "build"))
res(bj.get("name") == "build (${{ matrix.chip }})", "AC1: ci.yml build has the check name build (${{ matrix.chip }}) (%r)" % bj.get("name"))
res(not runs_on(bj.get("if"), "pull_request") or "pull_request" not in triggers(wf["ci.yml"]), "AC1: ci.yml build does not run on pull_request or merge_group")
res(runs_on(bj.get("if"), "push") and "push" in triggers(wf["ci.yml"]), "AC1: ci.yml build runs on push")
# the job ci carries the verdict of build and candidate: always(), so a red or skipped need makes its check red, not missing, and the same skip of a push with no new commit
cij = wf["ci.yml"]["jobs"]["ci"]
res(cond("ci.yml", "ci") == "always() && join(github.event.commits.*.id, '') != ''", "AC1: ci.yml ci has the job-level if always() and the skip of a push with no new commit (%r)" % cond("ci.yml", "ci"))
res(cij.get("name") == "ci (${{ matrix.chip }})", "AC1: ci.yml ci has the check name ci (${{ matrix.chip }}) (%r)" % cij.get("name"))
res(not runs_on(cij.get("if"), "pull_request") or "pull_request" not in triggers(wf["ci.yml"]), "AC1: ci.yml ci does not run on pull_request or merge_group")
res(runs_on(cij.get("if"), "push") and "push" in triggers(wf["ci.yml"]), "AC1: ci.yml ci runs on push")

# ---- the suites moved to full-suite.yml (REQ-CI-007-AC2, AC4): schedule and workflow_dispatch only, never push or a pull request, and ci.yml holds none of them
FS = wf["full-suite.yml"]
res(set(triggers(FS)) == {"schedule", "workflow_dispatch"}, "AC1: full-suite.yml triggers only on schedule and workflow_dispatch (%s)" % sorted(triggers(FS)))
for j in ("suite-list", "suites", "allowlist-chain"):
    jb = (FS.get("jobs") or {}).get(j)
    res(jb is not None, "AC1: full-suite.yml has the job %s" % j)
    res(j not in (wf["ci.yml"].get("jobs") or {}), "AC1: ci.yml has no job %s" % j)
    res(not any(runs_on((jb or {}).get("if"), e) and e in triggers(FS) for e in PR_EVENTS + ("push",)),
        "AC1: full-suite.yml %s does not run on pull_request, merge_group or push" % j)
    res(("full-suite.yml:" + j) not in on_pr and ("full-suite.yml:" + j) not in jobs_on("push"),
        "AC1: full-suite.yml %s is in no pull-request or push job list" % j)
    res(runs_on((jb or {}).get("if"), "schedule") and runs_on((jb or {}).get("if"), "workflow_dispatch"),
        "AC1: full-suite.yml %s runs on schedule and workflow_dispatch" % j)

# ---- REQ-REL-014-AC2: supply-chain.yml and the list of required checks
sc = wf["supply-chain.yml"]
res("pull_request" not in triggers(sc), "AC2: supply-chain.yml has no pull_request trigger (%s)" % sorted(triggers(sc)))
res(set(triggers(sc)) == {"schedule", "workflow_dispatch"}, "AC2: supply-chain.yml runs on schedule and workflow_dispatch only (%s)" % sorted(triggers(sc)))
res("pin-age" not in (sc.get("jobs") or {}), "AC2: supply-chain.yml has no pin-age job")
res(not any(j.get("name") == "pin-age" for j in (sc.get("jobs") or {}).values()), "AC2: no job of supply-chain.yml is named pin-age")
res(set(sc.get("jobs") or {}) == {"daily-audit"}, "AC2: daily-audit is the job left in supply-chain.yml (%s)" % sorted(sc.get("jobs") or {}))
res(not any(k.startswith("supply-chain.yml:") for k in on_pr), "AC2: no job of supply-chain.yml runs on pull_request, merge_group or pull_request_target")
for jn in ("daily-audit",):
    jb = (sc.get("jobs") or {}).get(jn) or {}
    res(runs_on(jb.get("if"), "schedule") and runs_on(jb.get("if"), "workflow_dispatch") and not runs_on(jb.get("if"), "pull_request"),
        "AC2: %s runs on schedule and workflow_dispatch and not on pull_request (%r)" % (jn, jb.get("if")))
checks = json.load(open(root + "/.github/policy/required-checks.json"))["required_checks"]
scopes = {c["context"]: c["scope"] for c in checks}
res(len(scopes) == len(checks), "AC2: required-checks.json names no context twice")
res("pin-age" not in scopes, "AC2: required-checks.json has no pin-age entry")

# ---- REQ-REL-014-AC3: a push-scoped check is produced by a job that runs on push; acceptance is no entry
res("acceptance" not in scopes, "AC3: required-checks.json has no acceptance entry")
WANT = {"ci (amd64)": "push", "ci (arm64)": "push", "candidate": "push"}
res(scopes == WANT, "AC3: required-checks.json holds exactly the three remaining contexts with their scopes (diff: %s)"
    % sorted(k for k in set(scopes) | set(WANT) if scopes.get(k) != WANT.get(k)))
res("allowlist-chain" not in scopes, "AC3: required-checks.json has no allowlist-chain entry")
on_push = jobs_on("push")
produced = {}
for key in on_push:
    f, j = key.split(":")
    nm = wf[f]["jobs"][j].get("name", j)
    for chip in (["amd64", "arm64"] if "${{ matrix.chip }}" in nm else [None]):   # a matrix name is one check per leg
        produced.setdefault(nm.replace("${{ matrix.chip }}", chip) if chip else nm, []).append(key)
for ctx, scope in sorted(scopes.items()):
    if scope == "push":
        res(ctx in produced, "AC3: the push-scoped check %s is produced by a job that runs on push (%s)" % (ctx, produced.get(ctx)))
print("\n".join(results))
PY
)
echo "$out"
pass=$(printf '%s\n' "$out" | grep -c '^ok: ')
failn=$(printf '%s\n' "$out" | grep -vc '^ok: ')
echo "chain-pull-request-checks: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
