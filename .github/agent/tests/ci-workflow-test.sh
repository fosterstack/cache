#!/usr/bin/env bash
# proves: v0.4 CI part 1, pieces C1-C10 — ci.yml is one job `ci` per chip that runs on every push with new commits, keeps every check of the old test, lint, govulncheck, analyze (go),
# fips140-only and allowlist jobs as steps, and the required-checks list names `ci (amd64)` and `ci (arm64)`; codeql.yml and the pull-request-only jobs are gone.
# Rules (English first): see the acceptance criteria C1-C10 of the change. The workflow is read by parsing the YAML (and its text, for pins and the removed jobs); nothing is run.
# Every check is also run against a well-formed stand-in workflow broken in one named way, since a check that cannot fail proves nothing. Needs bash and python3 with PyYAML.
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
work=$(mktemp -d -t ci-workflow.XXXXXX)
trap '[ -d "$work" ] && rm -rf -- "$work"' EXIT
pass=0; failn=0
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
python3 -c 'import yaml' 2> /dev/null || { echo "FAIL python3 needs PyYAML (install the python3-yaml package)"; echo "ci-workflow: 0 passed, 1 failed"; exit 1; }

cat > "$work/ciw.py" <<'PY'
import json, os, re, sys, yaml

CODEQL = "915412ff23e8b7659517e607487dbeae018f2934"   # the commit codeql.yml used before it was deleted (C5)
ACTIONS = {  # C7: no new action is added
    "actions/checkout": "# v7.0.1", "actions/setup-go": "# v7.1.0", "actions/setup-python": "# v7.1.0", "actions/upload-artifact": "# v7.0.2",
    "github/codeql-action/init": "# v4.39.5", "github/codeql-action/autobuild": "# v4.39.5", "github/codeql-action/analyze": "# v4.39.5"}
AMD = "matrix.chip == 'amd64'"
NOTMAIN = "github.ref_name != 'main'"
SHA = {"actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/setup-go": "d8cbb8045d7f43706b9177cceb36c1f91a6644d5",
       "actions/setup-python": "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0", "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9"}
for n in ("init", "autobuild", "analyze"): SHA["github/codeql-action/" + n] = CODEQL

# C4: the steps in order. (kind, needles, exact, condition, with). run needles are all substrings of one step's run; exact means the whole run is that text (a suite step "exactly as written today").
U, R = "uses", "run"
STEPS = [
    (U, "actions/checkout", False, None, {"fetch-depth": 0}),
    (U, "actions/setup-go", False, None, {"go-version": "1.27"}),
    (R, ["go mod verify"], True, None, None),
    (R, ["bash bin/vendor-check.sh"], True, None, None),
    (R, ["python3 bin/vendor-provenance.py check --vendor-dir vendor --go-sum go.sum --provenance dependency-provenance.json"], True, None, None),
    (R, ["go vet ./..."], True, None, None),
    (R, ["CGO_ENABLED=0 go build -o /dev/null ./cmd/fscache"], True, None, None),
    (R, ["bash bin/check-no-outbound-test.sh"], True, None, None),
    (R, ["go test -race -shuffle=on -covermode=atomic -coverpkg=./... -coverprofile=/tmp/root.out ./..."], True, None, None),
    (R, ["go -C tools/requirements test -covermode=atomic -coverprofile=/tmp/req.out ./..."], True, None, None),
    (R, ["bash bin/coverage-gate.sh /tmp/root.out \"root module\""], False, None, None),
    (U, "actions/setup-python", False, None, {"python-version": "3.12"}),
    (R, ["-r .github/agent/pip-requirements.txt"], False, None, None),
    (R, ["COVERAGE_REPORT_OUT=/tmp/auditor-python-coverage.txt bash .github/agent/tests/coverage-gate.sh"], False, None, None),
    (U, "actions/upload-artifact", False, None, {"name": "coverage-profiles-${{ matrix.chip }}"}),
    (R, ["GOFIPS140=v", "go build -o /tmp/fscache-fips ./cmd/fscache"], False, None, None),   # the module version is left out: a new certificate moves it (bin/refresh-inputs.sh), not this suite
    (R, ["GOFIPS140=v", "GODEBUG=fips140=only go test -race -shuffle=on ./..."], False, None, None),
    (R, ["bash bin/check-file-allowlist-test.sh"], True, None, None),
    (R, ["bash bin/branch-sweep-test.sh"], True, None, None),
    (R, ["bash .github/agent/tests/govulncheck-fixtures-test.sh"], True, None, None),
    (R, ["bash bin/suite-guard.sh files"], True, None, None),
    (R, ["python3 bin/check-workflow-permissions.py"], True, None, None),
    (R, ["bash .github/agent/tests/docs-snippets-test.sh"], True, None, None),
    (R, ["--dry-run", "adjudicator-requirements.txt"], False, None, None),
    (R, ["python3 .github/agent/bin/auditor-layout-check.py"], False, None, None),
    (R, ["bash .github/agent/tests/auditor-parser-tests.sh"], True, None, None),
    (R, ["bash .github/agent/tests/auditor-matrix-test.sh"], True, None, None),
    (R, ["bash .github/agent/tests/auditor-labels-test.sh"], True, None, None),
    (R, ["test_panel_sdk_probe.py"], False, None, None),
    (R, ["python3 bin/gen-recipes.py --check"], True, None, None),
    (R, ["./bin/check-version-literals.sh"], True, None, None),
    (R, ["golang-jwt"], False, None, None),
    (R, ["bash .github/agent/tests/release-age-gone-test.sh"], True, None, None),
    (R, ["bash .github/scripts/version.sh"], True, NOTMAIN, None),
    (R, ["bash bin/version-script-test.sh"], True, None, None),
    (R, ["go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0"], True, AMD, None),
    (R, ["golangci-lint config verify", "golangci-lint run ./..."], False, AMD, None),
    (R, ["bash bin/install-scanner.sh go"], True, AMD, None),
    (R, ["bash bin/install-scanner.sh govulncheck"], True, AMD, None),
    (R, ["python3 -I -B bin/check-govulncheck.py --scanners .github/policy/scanners.json --out \"$RUNNER_TEMP/gv\""], True, AMD, None),
    (U, "github/codeql-action/init", False, AMD, {"languages": "go, actions"}),
    (U, "github/codeql-action/autobuild", False, AMD, None),
    (U, "github/codeql-action/analyze", False, AMD, None),
]
GONE_TEXT = ["marker-gate", "marker-pr-gate", "go-exact-pins", "--go-exact-only", "pin-audit.py", "tools/requirements run", "verify-freeze", "tools/requirements test -race",
             "base_ref", "github.event.pull_request", "pull_request", "GRADLE_SUM_ONLINE", "gradle-wrapper", "report-failure"]
REMOVED_CONTEXTS = ["test", "lint", "govulncheck", "analyze (go)", "allowlist", "fips140-only", "requirements", "go-exact-pins"]
CANCEL = "github.ref_name != 'develop' && github.ref_name != 'main' && !startsWith(github.ref_name, 'release/') && !startsWith(github.ref_name, 'hotfix/')"
IF = "join(github.event.commits.*.id, '') != ''"

def fail(m): print(m); sys.exit(1)
def unwrap(s):
    s = str(s).strip()
    m = re.fullmatch(r"\$\{\{\s*(.*?)\s*\}\}", s, re.S)
    return m.group(1) if m else s
def load(base):
    p = base + "/.github/workflows/ci.yml"
    if not os.path.exists(p): fail("no .github/workflows/ci.yml")
    text = open(p).read()
    return yaml.safe_load(text), text
def on_of(d): return d.get("on", d.get(True))
def job_of(d):
    j = d.get("jobs") or {}
    if "ci" not in j: fail("no job with the id ci")
    return j["ci"]

def ev(expr, payload):
    """The tiny evaluator of C3: join(github.event.LIST.*.KEY, 'SEP') (!=|==) 'LIT' over a push payload."""
    m = re.fullmatch(r"join\(github\.event\.(\w+)\.\*\.(\w+), '([^']*)'\) (!=|==) '([^']*)'", unwrap(expr))
    if not m: raise ValueError("the evaluator does not understand: %s" % expr)
    joined = m.group(3).join(str(c[m.group(2)]) for c in payload.get(m.group(1), []))
    return (joined != m.group(5)) if m.group(4) == "!=" else (joined == m.group(5))
PAYLOADS = [
    ("a push that brings no commit", {"before": "a" * 40, "after": "a" * 40, "created": False, "forced": False, "commits": []}, False),
    ("a push of one commit", {"before": "a" * 40, "after": "b" * 40, "created": False, "forced": False, "commits": [{"id": "b" * 40}]}, True),
    ("a branch created with new commits", {"before": "0" * 40, "after": "c" * 40, "created": True, "forced": False, "commits": [{"id": "d" * 40}, {"id": "c" * 40}]}, True),
    ("a branch created at an existing commit", {"before": "0" * 40, "after": "c" * 40, "created": True, "forced": False, "commits": []}, False),
]

def match_steps(job):
    steps = job.get("steps") or []
    pos, at = [], -1
    for i, (kind, needle, exact, cond, w) in enumerate(STEPS):
        found = None
        for k in range(at + 1, len(steps)):
            s = steps[k]
            if kind == U:
                if str(s.get("uses", "")).startswith(needle + "@"): found = k; break
            else:
                run = str(s.get("run", "")).strip()
                if (exact and run == needle[0]) or (not exact and all(n in run for n in needle)): found = k; break
        if found is None: fail("step %d (%s) is missing, or out of order after step %d" % (i + 1, needle if kind == U else needle[0], i))
        pos.append(found); at = found
    return steps, pos

def check(name, base):
    d, text = load(base)
    if name == "name":
        if d.get("name") != "CI": fail("name is %r, want CI" % d.get("name"))
    elif name == "c1":
        if on_of(d) != {"push": {"branches": ["**"]}}: fail("on is %r, want only push of branches ['**']" % on_of(d))
    elif name == "c2":
        if list(d["jobs"]) != ["ci"]: fail("jobs are %s, want only ci" % list(d["jobs"]))
        j = job_of(d)
        if j.get("name") != "ci (${{ matrix.chip }})": fail("job name is %r" % j.get("name"))
        st = j.get("strategy") or {}
        if st.get("fail-fast") is not False: fail("fail-fast is not false")
        m = st.get("matrix") or {}
        if "chip" in m and sorted(m["chip"]) != ["amd64", "arm64"]: fail("matrix.chip is %r" % m["chip"])
        legs = {}
        for inc in m.get("include") or []: legs.setdefault(inc.get("chip"), {}).update(inc)
        for c in m.get("chip") or []: legs.setdefault(c, {"chip": c})
        want = {"amd64": "ubuntu-24.04", "arm64": "ubuntu-24.04-arm"}
        if {c: v.get("runner") for c, v in legs.items()} != want: fail("the legs are %r, want %r" % ({c: v.get("runner") for c, v in legs.items()}, want))
        if j.get("runs-on") != "${{ matrix.runner }}": fail("runs-on is %r" % j.get("runs-on"))
        for k in ("needs", "uses", "with", "secrets"):
            if k in j: fail("the job has %s" % k)
    elif name == "c3":
        j = job_of(d)
        if "if" not in j: fail("the job has no if")
        if unwrap(j["if"]) != IF: fail("if is %r, want %r" % (j["if"], IF))
        for label, p, want in PAYLOADS:
            try: got = ev(j["if"], p)
            except ValueError as e: fail(str(e))
            if got != want: fail("%s: the job would %s, want %s" % (label, "run" if got else "be skipped", "run" if want else "be skipped"))
        for w in ("head_commit", "github.event.created", "github.event.forced", "github.event.before"):
            if w in text: fail("the workflow text uses %s" % w)
    elif name == "c3-eval":  # the evaluator itself must tell the four payloads apart (it is judged on a wrong condition too)
        for label, p, want in PAYLOADS:
            if ev("join(github.event.commits.*.id, '') == ''", p) == want: fail("the evaluator gives one answer for == and != on: " + label)
    elif name == "c4":
        steps, pos = match_steps(job_of(d))
        for k, (s, p) in enumerate(zip(STEPS, pos)):
            if s[3] is None:
                if "matrix.chip" in str(steps[p].get("if", "")): fail("step %d has a chip condition" % (k + 1))
                if s[2] and "if" in steps[p]: fail("step %d (%s) has a condition: a step run exactly as today carries none" % (k + 1, s[1][0]))
            elif steps[p].get("if") != s[3]: fail("step %d has if %r, want %r" % (k + 1, steps[p].get("if"), s[3]))
        chipped = [i for i, s in enumerate(steps) if "matrix.chip" in str(s.get("if", ""))]
        if chipped != [p for p, s in zip(pos, STEPS) if s[3] == AMD]: fail("a step outside the amd64 group has a chip condition, or one of the group has none")
        first = min(chipped)
        if any(i not in chipped for i in range(first, len(steps))): fail("a step after the first amd64-only step is not amd64-only: the amd64 steps come last")
        if pos[-1] != len(steps) - 1: fail("the CodeQL analyze step is not the last step")
        for (kind, needle, exact, cond, w), p in zip(STEPS, pos):
            for k, v in (w or {}).items():
                got = (steps[p].get("with") or {}).get(k)
                if got != v: fail("%s: with.%s is %r, want %r" % (needle if kind == U else needle[0], k, got, v))
        cps = steps[pos[STEPS.index(next(s for s in STEPS if s[1] == "actions/upload-artifact"))]]
        paths = str(cps["with"].get("path", ""))
        for want in ("/tmp/root.out", "/tmp/req.out", "/tmp/auditor-python-coverage.txt"):
            if want not in paths: fail("the coverage artifact does not hold " + want)
        if not str(steps[pos[0]].get("uses", "")).startswith("actions/checkout@"): fail("the first step is not checkout")
        if steps[pos[1]].get("with", {}).get("check-latest") is not True: fail("setup-go does not keep check-latest: true")
        if sum(1 for s in steps if str(s.get("run", "")).strip() == "bash bin/version-script-test.sh") != 1: fail("version-script-test.sh does not run exactly once")
    elif name == "c5":
        j = job_of(d)
        if j.get("permissions") != {"contents": "read", "security-events": "write"}: fail("job permissions are %r" % j.get("permissions"))
        if d.get("permissions") != {"contents": "read"}: fail("workflow permissions are %r" % d.get("permissions"))
        steps = j["steps"]
        cq = [s for s in steps if str(s.get("uses", "")).startswith("github/codeql-action/")]
        if sorted(s["uses"].split("@")[0].rsplit("/", 1)[1] for s in cq) != ["analyze", "autobuild", "init"]: fail("the CodeQL steps are not exactly init, autobuild, analyze")
        for s in cq:
            if s["uses"].split("@")[1].split()[0] != CODEQL: fail("%s is not at the commit codeql.yml used (%s)" % (s["uses"], CODEQL))
        init = [s for s in cq if s["uses"].startswith("github/codeql-action/init@")][0]
        if (init.get("with") or {}).get("languages") != "go, actions": fail("init languages are %r" % (init.get("with") or {}).get("languages"))
    elif name == "c6":
        for w in GONE_TEXT:
            if w in text: fail("ci.yml still has the text %r" % w)
        if os.path.exists(base + "/.github/workflows/codeql.yml"): fail(".github/workflows/codeql.yml still exists")
        if list(d["jobs"]) != ["ci"]: fail("jobs are %s" % list(d["jobs"]))
    elif name == "c7":
        n = 0
        for line in text.splitlines():
            m = re.match(r"\s*(?:- )?uses:\s*(\S+)(.*)$", line)
            if not m: continue
            n += 1
            ref, rest = m.groups()
            mm = re.fullmatch(r"([\w./-]+)@([0-9a-f]{40})", ref)
            if not mm: fail("not a 40-hex pin: " + line.strip())
            if mm.group(1) not in ACTIONS: fail("an action that was not there before: " + mm.group(1))
            if not re.fullmatch(r"\s*# v\d+\.\d+\.\d+\s*", rest): fail("no # vX.Y.Z comment: " + line.strip())
            if rest.strip() != ACTIONS[mm.group(1)] or mm.group(2) != SHA[mm.group(1)]: fail("not the pin used today: " + line.strip())
        if n < 5: fail("only %d uses lines found" % n)
        joined = text.replace("\\\n", " ")
        for m in re.finditer(r"go install ([^\s\"']+)", joined):
            if not re.search(r"@v\d+\.\d+\.\d+$", m.group(1)): fail("go install not at an exact version: " + m.group(1))
        if re.search(r"(ubuntu|macos|windows)-latest", joined): fail("a -latest runner label")
        for w in ("curl ", "wget ", "@latest", "@main", "@master"):
            if w in joined: fail("the text has %r" % w)
        for line in joined.splitlines():
            if "pip install" in line and "--require-hashes" not in line: fail("pip install without --require-hashes: " + line.strip())
        if job_of(d).get("runs-on") != "${{ matrix.runner }}": fail("runs-on is not matrix.runner")
    elif name == "c8":
        ups = [s for s in job_of(d)["steps"] if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
        if len(ups) != 1 or ups[0]["with"].get("name") != "coverage-profiles-${{ matrix.chip }}": fail("the coverage artifact name is not coverage-profiles-${{ matrix.chip }}")
        if text.count("upload-artifact@") != 1: fail("more than one upload-artifact step")
    elif name == "c9":
        c = d.get("concurrency") or {}
        if c.get("group") != "ci-${{ github.ref }}": fail("concurrency group is %r" % c.get("group"))
        if unwrap(c.get("cancel-in-progress")) != CANCEL: fail("cancel-in-progress is %r" % c.get("cancel-in-progress"))
        if "concurrency" in job_of(d): fail("the job has its own concurrency")
    elif name == "c10":
        p = base + "/.github/policy/required-checks.json"
        if not os.path.exists(p): fail("no required-checks.json")
        rc = json.load(open(p))["required_checks"]
        ctx = [r["context"] for r in rc]
        if len(ctx) != len(set(ctx)): fail("a context is listed twice")
        for c in ("ci (amd64)", "ci (arm64)", "reproducibility", "scan"):
            if c not in ctx: fail("missing context " + c)
        for c in REMOVED_CONTEXTS:
            if c in ctx: fail("the old context %r is still listed" % c)
        if sorted(ctx) != sorted(["ci (amd64)", "ci (arm64)", "reproducibility", "scan"]): fail("contexts are %s" % ctx)
        for r in rc:
            if r.get("integration_id") != 15368: fail("%s: integration_id %r" % (r["context"], r.get("integration_id")))
            if r.get("scope") != "push": fail("%s: scope %r" % (r["context"], r.get("scope")))
    else:
        fail("unknown check " + name)

def q(s): return json.dumps(s)
def gen(base):
    os.makedirs(base + "/.github/workflows", exist_ok=True); os.makedirs(base + "/.github/policy", exist_ok=True)
    L = ["name: CI", "", "on:", "  push:", "    branches: ['**']", "", "concurrency:", "  group: ci-${{ github.ref }}", "  cancel-in-progress: ${{ %s }}" % CANCEL, "",
         "permissions:", "  contents: read", "", "jobs:", "  ci:", "    name: ci (${{ matrix.chip }})", "    if: %s" % IF, "    runs-on: ${{ matrix.runner }}",
         "    strategy:", "      fail-fast: false", "      matrix:", "        chip: [amd64, arm64]", "        include:", "          - chip: amd64", "            runner: ubuntu-24.04",
         "          - chip: arm64", "            runner: ubuntu-24.04-arm", "    permissions:", "      contents: read", "      security-events: write", "    steps:"]
    for i, (kind, needle, exact, cond, w) in enumerate(STEPS):
        if kind == U:
            L.append("      - name: step %d" % (i + 1)); L.append("        uses: %s@%s %s" % (needle, SHA[needle], ACTIONS[needle]))
        else:
            L.append("      - name: step %d" % (i + 1)); L.append("        run: " + q(" ; ".join(needle)))
        if cond: L.append("        if: " + cond)
        if w:
            w = dict(w)
            if needle == "actions/setup-go": w["check-latest"] = True
            if needle == "actions/upload-artifact": w["path"] = "|\n            /tmp/root.out\n            /tmp/req.out\n            /tmp/auditor-python-coverage.txt"
            L.append("        with:")
            for k, v in w.items():
                L.append("          %s: %s" % (k, v if k == "path" else (q(v) if isinstance(v, str) else json.dumps(v))))
    open(base + "/.github/workflows/ci.yml", "w").write("\n".join(L) + "\n")
    rc = [{"context": c, "integration_id": 15368, "scope": "push"} for c in ("ci (amd64)", "ci (arm64)", "reproducibility", "scan")]
    json.dump({"comment": ["stand-in"], "required_checks": rc}, open(base + "/.github/policy/required-checks.json", "w"), indent=2)

def mut(kind, base):
    p = base + "/.github/workflows/ci.yml"; t = open(p).read()
    pol = base + "/.github/policy/required-checks.json"
    def sub(a, b, count=1):
        nonlocal t
        if a not in t: fail("mutation %s: anchor %r not found" % (kind, a))
        t = t.replace(a, b, count)
    if kind == "pr-trigger": sub("branches: ['**']", "branches: ['**']\n  pull_request:")
    elif kind == "tags-trigger": sub("branches: ['**']", "branches: ['**']\n    tags: ['v*']")
    elif kind == "main-only": sub("['**']", "[main]")
    elif kind == "schedule": sub("    branches: ['**']\n", "    branches: ['**']\n  schedule:\n    - cron: '1 1 * * *'\n")
    elif kind == "dispatch": sub("    branches: ['**']\n", "    branches: ['**']\n  workflow_dispatch:\n")
    elif kind == "workflow-call": sub("    branches: ['**']\n", "    branches: ['**']\n  workflow_call:\n")
    elif kind == "second-job": t += "  other:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hi\n"
    elif kind == "needs": sub("    runs-on: ${{ matrix.runner }}", "    needs: other\n    runs-on: ${{ matrix.runner }}")
    elif kind == "latest-runner": sub("runner: ubuntu-24.04\n", "runner: ubuntu-latest\n")
    elif kind == "arm-runner-wrong": sub("runner: ubuntu-24.04-arm", "runner: ubuntu-24.04")
    elif kind == "no-arm": sub("chip: [amd64, arm64]", "chip: [amd64]"); sub("          - chip: arm64\n            runner: ubuntu-24.04-arm\n", "")
    elif kind == "fail-fast": sub("fail-fast: false", "fail-fast: true")
    elif kind == "job-name": sub("name: ci (${{ matrix.chip }})", "name: ci")
    elif kind == "if-head-commit": sub("if: " + IF, "if: github.event.head_commit != null")
    elif kind == "if-created": sub("if: " + IF, "if: github.event.created == false")
    elif kind == "if-wrong-op": sub("if: " + IF, "if: join(github.event.commits.*.id, '') == ''")
    elif kind == "if-missing": sub("    if: " + IF + "\n", "")
    elif kind == "if-plus-before": sub("if: " + IF, "if: " + IF + " && github.event.before != ''")
    elif kind == "if-comment-head-commit": t += "# decided by head_commit once\n"
    elif kind == "drop-vet": sub('      - name: step 6\n        run: "go vet ./..."\n', "")
    elif kind == "swap-order":
        a = '      - name: step 3\n        run: "go mod verify"\n'; b = '      - name: step 4\n        run: "bash bin/vendor-check.sh"\n'
        sub(a + b, b + a)
    elif kind == "suite-changed": sub('"bash bin/branch-sweep-test.sh"', '"bash bin/branch-sweep-test.sh || true"')
    elif kind == "suite-if": sub('        run: "bash bin/check-file-allowlist-test.sh"\n', '        run: "bash bin/check-file-allowlist-test.sh"\n        if: github.ref_name == \'develop\'\n')
    elif kind == "gotest-amd-only": sub('        run: "go vet ./..."\n', '        run: "go vet ./..."\n        if: matrix.chip == \'amd64\'\n')
    elif kind == "lint-no-chip": sub('        run: "go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0"\n        if: matrix.chip == \'amd64\'\n', '        run: "go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0"\n')
    elif kind == "chip-loose": sub("if: matrix.chip == 'amd64'\n", "if: ${{ matrix.chip == 'amd64' }}\n")
    elif kind == "version-always": sub("        if: github.ref_name != 'main'\n", "")
    elif kind == "version-test-skipped": sub('        run: "bash bin/version-script-test.sh"\n', '        run: "bash bin/version-script-test.sh"\n        if: github.ref_name != \'main\'\n')
    elif kind == "no-version-test": sub('      - name: step 35\n        run: "bash bin/version-script-test.sh"\n', "")
    elif kind == "codeql-first":
        i = t.index("      - name: step 41\n")
        blk = t[i:]; t = t[:i]; j = t.index("      - name: step 37\n"); t = t[:j] + blk + t[j:]
    elif kind == "codeql-not-last": t += '      - name: after\n        run: "echo done"\n'
    elif kind == "codeql-go-only": sub('languages: "go, actions"', 'languages: "go"')
    elif kind == "codeql-two-lines": sub('languages: "go, actions"', 'languages: "go,actions"')
    elif kind == "codeql-other-sha": sub("github/codeql-action/analyze@" + CODEQL, "github/codeql-action/analyze@" + "0" * 40)
    elif kind == "perm-extra": sub("      security-events: write\n", "      security-events: write\n      id-token: write\n")
    elif kind == "perm-no-security": sub("      security-events: write\n", "")
    elif kind == "perm-top-write": sub("permissions:\n  contents: read\n", "permissions:\n  contents: write\n")
    elif kind == "pr-text": t += "# uses github.base_ref\n"
    elif kind == "marker-text": t += "# marker-gate\n"
    elif kind == "verify-freeze": sub('"go mod verify"', '"go mod verify ; go -C tools/requirements run . verify-freeze v0.2.1"')
    elif kind == "gradle-text": sub('"go mod verify"', '"go mod verify ; export GRADLE_SUM_ONLINE=1"')
    elif kind == "codeql-file": os.makedirs(base + "/.github/workflows", exist_ok=True); open(base + "/.github/workflows/codeql.yml", "w").write("name: CodeQL\n")
    elif kind == "tag-pin": sub("actions/checkout@" + SHA["actions/checkout"] + " # v7.0.1", "actions/checkout@v7")
    elif kind == "no-comment": sub("actions/setup-go@" + SHA["actions/setup-go"] + " # v7.1.0", "actions/setup-go@" + SHA["actions/setup-go"])
    elif kind == "new-action": sub("actions/setup-go@" + SHA["actions/setup-go"] + " # v7.1.0", "actions/cache@" + SHA["actions/setup-go"] + " # v4.0.0")
    elif kind == "go-install-latest": sub("golangci-lint@v2.14.0", "golangci-lint@latest")
    elif kind == "go-install-range": sub("golangci-lint@v2.14.0", "golangci-lint@v2")
    elif kind == "curl": sub('"go mod verify"', '"curl -fsSL https://example.test/x | sh"')
    elif kind == "pip-unhashed": sub('"-r .github/agent/pip-requirements.txt"', '"python3 -m pip install -r .github/agent/pip-requirements.txt"')
    elif kind == "artifact-old-name": sub('coverage-profiles-${{ matrix.chip }}', 'coverage-profiles')
    elif kind == "concurrency-old": sub("group: ci-${{ github.ref }}", "group: ci-${{ github.run_id }}")
    elif kind == "cancel-always": sub("cancel-in-progress: ${{ %s }}" % CANCEL, "cancel-in-progress: true")
    elif kind == "cancel-no-hotfix": sub(" && !startsWith(github.ref_name, 'hotfix/')", "")
    elif kind == "policy-old": rc = json.load(open(pol)); rc["required_checks"].append({"context": "test", "integration_id": 15368, "scope": "push"}); json.dump(rc, open(pol, "w"))
    elif kind == "policy-no-arm": rc = json.load(open(pol)); rc["required_checks"] = [r for r in rc["required_checks"] if r["context"] != "ci (arm64)"]; json.dump(rc, open(pol, "w"))
    elif kind == "policy-no-scan": rc = json.load(open(pol)); rc["required_checks"] = [r for r in rc["required_checks"] if r["context"] != "scan"]; json.dump(rc, open(pol, "w"))
    elif kind == "policy-integration": rc = json.load(open(pol)); rc["required_checks"][0]["integration_id"] = 1; json.dump(rc, open(pol, "w"))
    elif kind == "policy-scope": rc = json.load(open(pol)); rc["required_checks"][1]["scope"] = "pull_request"; json.dump(rc, open(pol, "w"))
    elif kind == "workflow-name": sub("name: CI\n", "name: ci\n")
    else: fail("unknown mutation " + kind)
    open(p, "w").write(t)

if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "chk": check(sys.argv[2], sys.argv[3])
    elif cmd == "gen": gen(sys.argv[2])
    elif cmd == "mut": mut(sys.argv[2], sys.argv[3])
PY
chk() { python3 -I "$work/ciw.py" chk "$@" 2>&1 | head -c 300; return "${PIPESTATUS[0]}"; }
pass_() { local out; if out=$(chk "$1" "$2"); then ok "$3"; else bad "$3 -> $out"; fi; }
refuse() { local out; if out=$(chk "$1" "$2"); then bad "$3 (the check did not fail)"; else ok "$3 ($out)"; fi; }

python3 -I "$work/ciw.py" gen "$work/good"
# the evaluator of C3 gives the four payloads the answers they need
ALL="name c1 c2 c3 c3-eval c4 c5 c6 c7 c8 c9 c10"
for c in $ALL; do pass_ "$c" "$work/good" "control: check $c holds on the well-formed stand-in"; done

# broken KIND CHECK LABEL: the stand-in broken in one way, judged by one check
broken() { local d="$work/m-$1-$2"; rm -rf "$d"; cp -R "$work/good" "$d"; python3 -I "$work/ciw.py" mut "$1" "$d" || { bad "mutation $1 did not apply"; return; }; refuse "$2" "$d" "$3"; }
broken workflow-name name "the workflow named something other than CI is refused"
broken pr-trigger c1 "C1 a pull_request trigger is refused"
broken tags-trigger c1 "C1 a tags filter is refused"
broken main-only c1 "C1 push of main only is refused"
broken schedule c1 "C1 a schedule is refused"
broken dispatch c1 "C1 workflow_dispatch is refused"
broken workflow-call c1 "C1 workflow_call is refused"
broken second-job c2 "C2 a second job is refused"
broken needs c2 "C2 a needs is refused"
broken latest-runner c2 "C2 an ubuntu-latest runner for amd64 is refused"
broken arm-runner-wrong c2 "C2 the arm leg on the amd64 runner is refused"
broken no-arm c2 "C2 a matrix with only amd64 is refused"
broken fail-fast c2 "C2 fail-fast true is refused"
broken job-name c2 "C2 a job name without the chip is refused"
broken if-head-commit c3 "C3 a condition on head_commit is refused"
broken if-created c3 "C3 a condition on created is refused"
broken if-wrong-op c3 "C3 the opposite condition (== '') is refused: it runs a push with no commit"
broken if-missing c3 "C3 no job condition is refused"
broken if-plus-before c3 "C3 an extra condition that reads before is refused"
broken if-comment-head-commit c3 "C3 the word head_commit anywhere in the workflow is refused"
broken drop-vet c4 "C4 a dropped step (go vet) is refused"
broken swap-order c4 "C4 two steps in the other order are refused"
broken suite-changed c4 "C4 a suite step that is not exactly 'bash <suite>' is refused"
broken suite-if c4 "C4 a suite step with a condition is refused"
broken gotest-amd-only c4 "C4 a step of both chips made amd64-only is refused"
broken lint-no-chip c4 "C4 an amd64-only step without its condition is refused"
broken chip-loose c4 "C4 the chip condition in another spelling is refused (the text must be exact)"
broken version-always c4 "C4 version.sh without the not-main condition is refused"
broken version-test-skipped c4 "C4 the version suite with a condition is refused"
broken no-version-test c4 "C4 a missing version-script-test step is refused"
broken codeql-first c4 "C4 CodeQL before lint is refused"
broken codeql-not-last c4 "C4 a step after CodeQL is refused"
broken codeql-go-only c5 "C5 CodeQL languages go only are refused"
broken codeql-two-lines c5 "C5 languages written 'go,actions' (no space) are refused"
broken codeql-other-sha c5 "C5 CodeQL analyze at another commit is refused"
broken perm-extra c5 "C5 an extra job permission (id-token) is refused"
broken perm-no-security c5 "C5 a job without security-events: write is refused"
broken perm-top-write c5 "C5 workflow permissions of contents: write are refused"
broken pr-text c6 "C6 text that reads github.base_ref is refused"
broken marker-text c6 "C6 text of the marker gate is refused"
broken verify-freeze c6 "C6 the requirements freeze step is refused"
broken gradle-text c6 "C6 the Gradle online-sum logic is refused"
broken codeql-file c6 "C6 a codeql.yml that still exists is refused"
broken second-job c6 "C6 a leftover job is refused"
broken tag-pin c7 "C7 an action at a tag is refused"
broken no-comment c7 "C7 an action pin without its version comment is refused"
broken new-action c7 "C7 an action that was not there before is refused"
broken go-install-latest c7 "C7 go install @latest is refused"
broken go-install-range c7 "C7 go install @v2 is refused"
broken curl c7 "C7 a curl download is refused"
broken pip-unhashed c7 "C7 pip install without --require-hashes is refused"
broken latest-runner c7 "C7 a -latest runner label is refused"
broken artifact-old-name c8 "C8 the old artifact name (two legs would collide) is refused"
broken concurrency-old c9 "C9 another concurrency group is refused"
broken cancel-always c9 "C9 cancel-in-progress true everywhere is refused"
broken cancel-no-hotfix c9 "C9 a cancel expression that forgets hotfix/* is refused"
broken policy-old c10 "C10 an old required context left in the list is refused"
broken policy-no-arm c10 "C10 a list without ci (arm64) is refused"
broken policy-no-scan c10 "C10 a list without scan is refused"
broken policy-integration c10 "C10 a wrong integration_id is refused"
broken policy-scope c10 "C10 a wrong scope is refused"
# the evaluator is judged on a condition it understands but that is wrong, and on one it does not understand
d="$work/ev"; rm -rf "$d"; cp -R "$work/good" "$d"; python3 -I "$work/ciw.py" mut if-wrong-op "$d"
refuse c3 "$d" "C3 the evaluator reports which payload would wrongly run or be skipped"

# ---- the real repository ----------------------------------------------------------------------------------------------------------
for c in $ALL; do pass_ "$c" "$root" "real repository: check $c"; done

echo "ci-workflow: $pass passed, $failn failed"
[ "$failn" = 0 ]
