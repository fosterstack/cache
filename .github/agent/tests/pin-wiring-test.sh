#!/usr/bin/env bash
# proves: REQ-CI-001-AC1, REQ-CI-001-AC2, REQ-CI-001-AC3, REQ-CI-001-AC4 — the gate allowlist-chain is accepted only exactly (the gate cases)
# proves: REQ-CI-005-AC2 — a suite counted by its own step is accepted only as exactly `bash PATH`, and the suites matrix only in its judged structure (the count-step and suites cases)
# proves: REQ-REL-004-AC13 — ci.yml's candidate job steps are exactly the judged list, in order, ending in the candidate images' push and the candidate's git tag created through the API; a missing, added or reordered step, or a tag made by a push, is refused (the candidate cases)
# proves: REQ-REL-004-AC1 — the pull-request gate's govulncheck job judges the way Check does: it is accepted only in exactly its form (the govulncheck-gate cases)
# proves: REQ-REL-014-AC1 — the job ci runs on every push that brings a commit, on nothing else, accepted only exactly (the trigger and condition cases)
# proves: REQ-CI-007-AC4 — the jobs suite-list, suites and allowlist-chain of full-suite.yml run on a schedule and on workflow_dispatch only, the gate only as `always()` (plain or in an expression), accepted only exactly (the full-suite event cases)
# The workflow ci.yml (one job `ci`, matrix over the two chips; the steps of the old test, lint, govulncheck, analyze, fips140-only and allowlist jobs) runs a suite by a counting step (`bash PATH`); full-suite.yml runs every other suite by its own leg of the suites matrix, which the job suite-list computes
# from the tracked files, and its job allowlist-chain is the one gate over the suites job. The judge below takes the
# pinned actions, permissions and env of every job of ci.yml, the exact step list of the job ci
# and the check names of every other workflow. The judge of full-suite.yml takes the same hazards of every job of that file and the step lists' shape of the jobs
# suite-list, suites and allowlist-chain (not the text of the list and leg steps: ci-suites-matrix-test.sh judges those by running them). The real ci.yml and the real
# full-suite.yml must pass; each mutated copy must be caught.
set -euo pipefail
here=$(cd "$(dirname "$0")/../../.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0

judge() { PIN_WIRING_WORKFLOWS_DIR="${PIN_WIRING_WORKFLOWS_DIR:-$here/.github/workflows}" python3 - "$1" <<'PY'
import sys, os, yaml
# cheap pre-parse, BEFORE any structure is built: a token scan is linear and expands nothing, so an
# anchor/alias bomb cannot hang the judge
_text = open(sys.argv[1]).read()
_n = 0
for _t in yaml.scan(_text, Loader=yaml.BaseLoader):
    _n += 1
    if isinstance(_t, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken)):
        print("the workflow uses a YAML anchor or alias"); sys.exit(1)
    if _n > 200000:
        print("the workflow is implausibly large"); sys.exit(1)
# a duplicate mapping key silently keeps the LAST value in the parsed structure: refuse it anywhere in the file
_dups = []
def _walk(n, path):
    if isinstance(n, yaml.MappingNode):
        seen = set()
        for k, v in n.value:
            kk = k.value if isinstance(k, yaml.ScalarNode) else None
            if kk in seen:
                _dups.append(path + "/" + str(kk))
            seen.add(kk)
            _walk(v, path + "/" + str(kk))
    elif isinstance(n, yaml.SequenceNode):
        for i, v in enumerate(n.value):
            _walk(v, path + "/" + str(i))
_walk(yaml.compose(_text, Loader=yaml.BaseLoader), "")
if _dups:
    print("the workflow has duplicate YAML key(s): " + ", ".join(_dups[:5])); sys.exit(1)
d = yaml.load(_text, Loader=yaml.BaseLoader)   # every scalar a string, as GitHub reads it
bad = []
# REQ-CI-005: a suite counted by its own step is run by exactly `bash PATH` (PATH the suite's repo path). A counting step has no key but name and run (a skipped or
# failure-tolerant step would drop the suite from the run), shares its run with no other line, and a suite is counted by one step of the workflow at most.
# A line that names a suite path in any other form is refused.
import json, re
_COUNT_ = re.compile(r"bash ((?:bin|\.github/agent/tests)/[^ /]+-test\.sh)")
_SUITE_PATH_ = re.compile(r"(?:bin|\.github/agent/tests)/[^ /]+-test\.sh")
_counted_ = []
if isinstance(d, dict):
    for _jid_, _j_ in (d.get("jobs") or {}).items():
        for _st_ in (_j_.get("steps") or []) if isinstance(_j_, dict) else []:
            if isinstance(_st_, dict) and isinstance(_st_.get("run"), str):
                _old_ = _st_["run"].split("\n")
                for _o_ in _old_:
                    if _o_.lstrip().startswith("#"):
                        continue
                    _m_ = _COUNT_.fullmatch(_o_)
                    if _m_:
                        _counted_.append(_m_.group(1))
                        for _k_ in sorted(set(_st_) - {"name", "run"}):
                            bad.append(f"the counting step `{_o_}` has `{_k_}` (a counting step has no key but name and run)")
                        if len(_old_) != 1:
                            bad.append(f"the counting step `{_o_}` shares its run text with other lines")
                    elif _SUITE_PATH_.search(_o_):
                        bad.append(f"the job {_jid_} has a line that runs a suite in a form that is not exactly a counting step: `{_o_.strip()}`")
for _c_ in sorted({c for c in _counted_ if _counted_.count(c) > 1}):
    bad.append(f"the suite {_c_} is counted by more than one step (REQ-CI-005-AC1: a suite is run once)")
for k in sorted(set(d) - {"name", "on", "permissions", "jobs", "concurrency"}):
    bad.append(f"the workflow sets `{k}`")
# the one concurrency block (v0.4, C9, R3): a group that starts with `ci-` and a cancel-in-progress, nothing else. WHICH refs it cancels and which keep every run is judged by ci-workflow-test.sh, which evaluates
# both expressions for develop, main, release/*, hotfix/*, feature/*, bugfix/* and dependabot/*; a text pinned here would only have to be changed with it.
# Concurrency groups are repository-wide: another workflow that picks a colliding group is not checked here (a computed group defeats a prefix check, and a cancel fails closed:
# a cancelled check is not a success).
if "concurrency" in d and (not isinstance(d["concurrency"], dict) or set(d["concurrency"]) != {"group", "cancel-in-progress"} or not str(d["concurrency"]["group"]).startswith("ci-")):
    bad.append("the workflow's concurrency is not the reviewed block")
if d.get("permissions") != {"contents": "read"}:
    bad.append("the workflow permissions are not exactly {contents: read}")
on = d.get("on", {})
# the only trigger of ci.yml is a push of any branch (C1): a check belongs to a commit, so a push run on a pull request's latest commit satisfies the pull request. A pull_request,
# merge_group, workflow_call, workflow_dispatch, schedule or tag trigger would carry another context into the reviewed concurrency group.
if on != {"push": {"branches": ["**"]}}:
    bad.append("ci.yml is not triggered by exactly `push` of `branches: ['**']` and nothing else")
# no job of ci.yml may carry a concurrency setting: a job group competes with its parent workflow's group and can cancel the whole run
for _jid, _j in (d.get("jobs") or {}).items():
    if isinstance(_j, dict) and "concurrency" in _j:
        bad.append(f"the job {_jid} has `concurrency`")
    if isinstance(_j, dict) and "uses" in _j:
        bad.append(f"the job {_jid} calls a reusable workflow (`uses` on a job)")
    if isinstance(_j, dict) and ("defaults" in _j or "continue-on-error" in _j):
        bad.append(f"the job {_jid} has `defaults` or `continue-on-error`")
    for _st_ in (_j.get("steps") or []) if isinstance(_j, dict) else []:
        if isinstance(_st_, dict) and "continue-on-error" in _st_:
            bad.append(f"the job {_jid} has a step with `continue-on-error` ({_st_.get('name') or _st_.get('uses') or _st_.get('run')})")
if "defaults" in d:
    bad.append("the workflow sets `defaults` (a shell override could skip every run)")
if "env" in d:
    bad.append("the workflow sets `env`")
job = d.get("jobs", {}).get("build", {})
steps_ = job.get("steps", [])
# nothing may redirect how the steps of any job execute (step 8 r3, residual 2): a shell startup file, an environment or PATH written for later steps, interpreter search paths
hooks = ("BASH_ENV", "GITHUB_ENV", "GITHUB_PATH")
risky = {"BASH_ENV", "ENV", "PATH", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "SHELLOPTS", "BASHOPTS", "PS4", "IFS",
         "PROMPT_COMMAND", "CDPATH", "GLOBIGNORE", "TMPDIR", "HOME", "XDG_CONFIG_HOME"}
def is_risky(k):
    return k in risky or re.match(r"(GIT_|GITHUB_|LD_|DYLD_|PYTHON|BASH_|RUNNER_)", k) is not None
for _jid, _j in (d.get("jobs") or {}).items():
    if not isinstance(_j, dict):
        continue
    for h in hooks:
        if h in json.dumps(_j):
            bad.append(f"the job {_jid} mentions {h}")
    for where, env in [(f"the job {_jid}", _j.get("env"))] + [(f"step {i} of {_jid}", st.get("env")) for i, st in enumerate(_j.get("steps") or []) if isinstance(st, dict)]:
        if isinstance(env, dict):
            for k in sorted(k for k in env if is_risky(k)):
                bad.append(f"{where} sets env {k}")
# every action of ci.yml is one of the seven actions the job uses (four, and CodeQL's init, autobuild and analyze); a local action or another owner's action is refused in every job
_PINNED_ACTIONS = ("actions/checkout", "actions/setup-go", "actions/setup-python", "actions/upload-artifact", "github/codeql-action/init", "github/codeql-action/autobuild", "github/codeql-action/analyze")
# v0.4 part 2: the job candidate of ci.yml, and it alone, may also use actions/download-artifact (the apks of the two chips); no job assumes a cloud role: the CI scan is Grype and OSV-Scanner, Amazon Inspector scans at release
_CANDIDATE_ACTIONS = ("actions/checkout", "actions/download-artifact")
for _jid, _j in (d.get("jobs") or {}).items():
    _allowed_ = _CANDIDATE_ACTIONS if _jid == "candidate" else _PINNED_ACTIONS
    for _i, _st_ in enumerate((_j.get("steps") or []) if isinstance(_j, dict) else []):
        _u = _st_.get("uses") if isinstance(_st_, dict) else None
        if _u is not None and not (isinstance(_u, str) and re.fullmatch(r"(%s)@[^@]+" % "|".join(map(re.escape, _allowed_)), _u)):
            bad.append(f"the {_jid} step {_i + 1} ({_st_.get('name') or _u}) uses an action that is not one of ci.yml's")
for st in steps_:
    if str(st.get("uses", "")).startswith("actions/checkout@"):
        w = st.get("with") or {}
        for k in ("ref", "repository", "path"):
            if k in w:
                bad.append(f"the checkout selects another tree ({k})")
def norm(r):  # drop comment lines; the command text itself must match exactly. A comment line is one whose first
    # character after ONLY spaces and tabs is `#` (bash's rule; Python's str.strip/lstrip/splitlines also
    # treat U+00A0, U+3000, U+2028 ... as whitespace or line ends, which bash does not)
    return "\n".join(l for l in (r or "").strip(" \t\n").split("\n") if not l.lstrip(" \t").startswith("#"))
for st in steps_:
    if isinstance(st, dict) and "${{" in (st.get("run") or ""):   # raw text, comment lines included: an expression is rendered before bash sees it
        bad.append("a run text of the ci job contains a `${{` expression")
# the whole-job judgement of the first step: the full-depth checkout, nothing before it
co = [i for i, st in enumerate(steps_) if str(st.get("uses", "")).startswith("actions/checkout@")]
if not co or co[0] != 0:
    bad.append("the ci job does not start with the checkout")
elif steps_[0].get("with") != {"fetch-depth": "0"} or set(steps_[0]) - {"uses", "with"}:
    bad.append("the ci checkout is not exactly `fetch-depth: 0` and nothing else")
# the exact step lists (name, uses, with, env, if and run text with its comment lines dropped, in order) of the jobs that gate the required check: a suite cannot be deleted,
# edited, wrapped (|| true), reordered or given an environment (BASH_ENV, SHELLOPTS ...) without this judge, which a PR cannot change for itself (the gate runs
# main's copy), being changed first. Adding a step to one of these jobs means adding it here. The run text of the suite-list `list` step and of the suites leg is not judged here (ci-suites-matrix-test.sh runs it).
def _by_shape(st):
    """A step with `uses: name@<ref>` stands for every ref of that action: the ref is a pin, not job shape. The
    action name stays compared; the stand-in is a tuple, which no YAML scalar can equal."""
    u = st.get("uses")
    if isinstance(u, str) and u.count("@") == 1:
        st = dict(st, uses=(u.partition("@")[0], "@ref"))
    if "osv-scanner scan" in (st.get("run") or ""):   # the OSV-Scanner step: what it scans and how it fails is judged by running it (ci-workflow-test.sh, D3)
        return {"name": "<judged elsewhere>", "run": "<judged elsewhere>"}
    if "run" in st:
        st = dict(st, run=norm(st["run"]))
    if st.get("id") == "list" or "SUITE" in (st.get("env") or {}):   # the list step and the leg: run text (and the leg's name) are judged by ci-suites-matrix-test.sh
        st = dict(st, run="<judged elsewhere>", **({"name": "<judged elsewhere>"} if "SUITE" in (st.get("env") or {}) else {}))
    return st
JUDGED = json.loads(r'''
{
 "steps": {
  "build": [
   {
    "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    "with": {
     "fetch-depth": "0"
    }
   },
   {
    "uses": "actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5",
    "with": {
     "go-version": "1.27",
     "check-latest": "true"
    }
   },
   {
    "name": "go mod verify",
    "run": "go mod verify"
   },
   {
    "name": "vendor/ is what go mod vendor regenerates",
    "run": "bash bin/vendor-check.sh"
   },
   {
    "name": "dependency-provenance.json lists the modules of vendor/ with the hashes of go.sum (REQ-VEND-001-AC4)",
    "run": "python3 bin/vendor-provenance.py check --vendor-dir vendor --go-sum go.sum --provenance dependency-provenance.json"
   },
   {
    "name": "go vet",
    "run": "go vet ./..."
   },
   {
    "name": "static build (CGO_ENABLED=0)",
    "run": "CGO_ENABLED=0 go build -o /dev/null ./cmd/fscache"
   },
   {
    "name": "the cache's own code and the built binary have no HTTP client and no outbound dial (REQ-IMAGE-001-AC13)",
    "run": "bash bin/check-no-outbound-test.sh"
   },
   {
    "name": "go test (race), with the root module's coverage profile",
    "run": "go test -race -shuffle=on -covermode=atomic -coverpkg=./... -coverprofile=/tmp/root.out ./..."
   },
   {
    "name": "measure tools/requirements module",
    "run": "go -C tools/requirements test -covermode=atomic -coverprofile=/tmp/req.out ./..."
   },
   {
    "name": "enforce the coverage floor",
    "run": "fail=0\nbash bin/coverage-gate.sh /tmp/root.out \"root module\" > /tmp/coverage-gate.txt 2>&1 || fail=1\nbash bin/coverage-gate.sh /tmp/req.out \"tools/requirements module\" >> /tmp/coverage-gate.txt 2>&1 || fail=1\ncat /tmp/coverage-gate.txt\n{ echo \"## Statement coverage (zero-uncovered gate, max_uncovered=$(jq -r '.max_uncovered' .github/policy/coverage.json))\"; echo; echo '```'; cat /tmp/coverage-gate.txt; echo '```'; } >> \"$GITHUB_STEP_SUMMARY\"\n[ \"$fail\" -eq 0 ]"
   },
   {
    "uses": "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
    "with": {
     "python-version": "3.12"
    }
   },
   {
    "name": "pin pip (hash-checked)",
    "run": "python3 -m pip install --quiet --require-hashes --only-binary=:all: -r .github/agent/pip-requirements.txt\npython3 -m pip --version"
   },
   {
    "name": "auditor Python coverage \u2014 zero uncovered (REQ-AUD-18 AC2)",
    "run": "set -euo pipefail\npython3 -m pip install --quiet --require-hashes --only-binary=:all: -r .github/agent/coverage-requirements.txt\npython3 -m pip install --quiet --require-hashes --only-binary=:all: -r .github/agent/test-requirements.txt\nCOVERAGE_REPORT_OUT=/tmp/auditor-python-coverage.txt bash .github/agent/tests/coverage-gate.sh\n{ echo \"## Auditor Python coverage (REQ-AUD-18 AC2)\"; echo; echo '```'; cat /tmp/auditor-python-coverage.txt; echo '```'; } >> \"$GITHUB_STEP_SUMMARY\""
   },
   {
    "name": "publish both profiles as evidence",
    "uses": "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "with": {
     "name": "coverage-profiles-${{ matrix.chip }}",
     "path": "/tmp/root.out\n/tmp/req.out\n/tmp/auditor-python-coverage.txt\n",
     "retention-days": "90"
    }
   },
   {
    "name": "build the -fips variant (same env as the released binary)",
    "run": "CGO_ENABLED=0 GOFIPS140=@FIPS@ go build -o /tmp/fscache-fips ./cmd/fscache"
   },
   {
    "name": "full test suite, validated module, approved algorithms only",
    "run": "GOFIPS140=@FIPS@ GODEBUG=fips140=only go test -race -shuffle=on ./..."
   },
   {
    "name": "allowlist branch-scoping regressions",
    "run": "bash bin/check-file-allowlist-test.sh"
   },
   {
    "name": "govulncheck fixture modules materialize (never indexed by the dependency graph)",
    "run": "bash .github/agent/tests/govulncheck-fixtures-test.sh"
   },
   {
    "name": "suite guard (no tracked test file is empty)",
    "run": "bash bin/suite-guard.sh files"
   },
   {
    "name": "every reusable-workflow caller covers its callees' permissions (R01)",
    "run": "python3 bin/check-workflow-permissions.py"
   },
   {
    "name": "the documented Gradle and Maven snippets have the structure acceptance runs, and the Kubernetes reset order",
    "run": "bash .github/agent/tests/docs-snippets-test.sh"
   },
   {
    "name": "auditor Python requirements resolve (hash-pinned SDK + coverage tool)",
    "run": "for r in .github/agent/adjudicator-requirements.txt .github/agent/coverage-requirements.txt .github/agent/test-requirements.txt; do\n  python3 -m pip install --quiet --dry-run --ignore-installed --require-hashes --only-binary=:all: \\\n    --target \"$RUNNER_TEMP/resolve-check\" -r \"$r\"\ndone"
   },
   {
    "name": "auditor layout \u2014 everything auditor-related under .github/agent/ (REQ-AUD-18 AC1)",
    "run": "git ls-files | python3 .github/agent/bin/auditor-layout-check.py"
   },
   {
    "name": "auditor suites \u2014 parser unit tests and the requirements-matrix suite",
    "run": "bash .github/agent/tests/auditor-parser-tests.sh"
   },
   {
    "name": "auditor requirements-matrix suite (REQ-CI-005, a counting step)",
    "run": "bash .github/agent/tests/auditor-matrix-test.sh"
   },
   {
    "name": "auditor report-label suite (REQ-CI-005, a counting step)",
    "run": "bash .github/agent/tests/auditor-labels-test.sh"
   },
   {
    "name": "the probe's one-request-per-seat cap against the hash-pinned SDKs (REQ-SCAN-008)",
    "run": "set -euo pipefail\npython3 -m venv \"$RUNNER_TEMP/panel-sdk\"\n\"$RUNNER_TEMP/panel-sdk/bin/python\" -m pip install --quiet --require-hashes --only-binary=:all: -r .github/agent/pip-requirements.txt\n\"$RUNNER_TEMP/panel-sdk/bin/python\" -m pip --version\n\"$RUNNER_TEMP/panel-sdk/bin/pip\" install --quiet --require-hashes --only-binary=:all: -r .github/agent/adjudicator-requirements.txt\nPANEL_SDK_TEST_REQUIRED=1 \"$RUNNER_TEMP/panel-sdk/bin/python\" .github/agent/bin/tests/test_panel_sdk_probe.py -v"
   },
   {
    "name": "the committed melange recipes are exactly the generator's output from build/melange.yaml.tmpl (REQ-BUILDTOOLS-001-AC5)",
    "run": "python3 bin/gen-recipes.py --check"
   },
   {
    "name": "no unmarked version literals in public docs",
    "run": "./bin/check-version-literals.sh"
   },
   {
    "name": "VEX tripwire \u2014 components answered by a VEX statement must stay absent",
    "run": "set -euo pipefail\nif grep -q 'golang-jwt' go.sum; then\n  echo \"::error::golang-jwt has entered go.sum. The published VEX statement for CVE-2024-51744 claims component_not_present, which is no longer true on its face. VEX statement requires review before this can merge \u2014 see .vex/README.md.\" >&2\n  exit 1\nfi\necho \"VEX tripwire: golang-jwt absent from go.sum, as the published statement asserts.\""
   },
   {
    "name": "no wait for new versions \u2014 no text of it, Dependabot proposes at once, the pin-age context stays, no job holds actions write (REQ-SUP-001 AC30, AC32, AC33)",
    "run": "bash .github/agent/tests/release-age-gone-test.sh"
   },
   {
    "name": "the version a build of this commit gets",
    "if": "github.ref_name != 'main'",
    "run": "bash .github/scripts/version.sh"
   },
   {
    "name": "the version script and the VERSION merge rule",
    "run": "bash bin/version-script-test.sh"
   },
   {
    "name": "this workflow file (the checks of CI's own shape)",
    "run": "bash .github/agent/tests/ci-workflow-test.sh"
   },
   {
    "name": "the rescan statement script",
    "run": "bash bin/rescan-statement-test.sh"
   },
   {
    "name": "install the pinned Go for the build",
    "if": "github.ref_name != 'main'",
    "run": "bash bin/install-scanner.sh go"
   },
   {
    "name": "install melange (pinned by checksum)",
    "if": "github.ref_name != 'main'",
    "run": "bash bin/install-build-tools.sh melange"
   },
   {
    "name": "pull the archive by its committed digest",
    "if": "github.ref_name != 'main'",
    "run": "bash bin/archive-pull.sh --pointer build/archive.json --out archive"
   },
   {
    "name": "unpack the host tools from the archive (bubblewrap for melange's runner)",
    "if": "github.ref_name != 'main'",
    "run": "python3 -I bin/install-host-bwrap.py --archive archive --lock build/locks/host-tools.lock --root host-tools"
   },
   {
    "name": "build this chip's apks",
    "if": "github.ref_name != 'main'",
    "run": "bash .github/scripts/build.sh apk"
   },
   {
    "name": "hand the apks to the candidate job",
    "if": "github.ref_name != 'main'",
    "uses": "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "with": {
     "name": "apk-${{ matrix.chip }}",
     "path": "out"
    }
   },
   {
    "name": "install golangci-lint (pinned)",
    "if": "matrix.chip == 'amd64'",
    "run": "go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0"
   },
   {
    "name": "golangci-lint (staticcheck, gofmt, goimports, md5/sha1 import ban)",
    "if": "matrix.chip == 'amd64'",
    "run": "gobin=\"$(go env GOPATH)/bin\"; export PATH=\"$gobin:$PATH\"   # the program named literally\ngolangci-lint config verify\ngolangci-lint run ./..."
   },
   {
    "name": "install the pinned Go (pinned by checksum)",
    "if": "matrix.chip == 'amd64'",
    "run": "bash bin/install-scanner.sh go"
   },
   {
    "name": "install govulncheck",
    "if": "matrix.chip == 'amd64'",
    "run": "bash bin/install-scanner.sh govulncheck"
   },
   {
    "name": "govulncheck (the same judgment as Check)",
    "if": "matrix.chip == 'amd64'",
    "run": "python3 -I -B bin/check-govulncheck.py --scanners .github/policy/scanners.json --out \"$RUNNER_TEMP/gv\""
   },
   {
    "name": "initialize CodeQL (the Go code and the workflow files)",
    "if": "matrix.chip == 'amd64'",
    "uses": "github/codeql-action/init@915412ff23e8b7659517e607487dbeae018f2934",
    "with": {
     "languages": "go, actions"
    }
   },
   {
    "name": "autobuild",
    "if": "matrix.chip == 'amd64'",
    "uses": "github/codeql-action/autobuild@915412ff23e8b7659517e607487dbeae018f2934"
   },
   {
    "name": "perform CodeQL analysis",
    "if": "matrix.chip == 'amd64'",
    "uses": "github/codeql-action/analyze@915412ff23e8b7659517e607487dbeae018f2934"
   }
  ],
  "candidate": [
   {
    "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    "with": {
     "fetch-depth": "0"
    }
   },
   {
    "name": "install apko (pinned by checksum)",
    "run": "bash bin/install-build-tools.sh apko"
   },
   {
    "name": "pull the archive by its committed digest",
    "run": "bash bin/archive-pull.sh --pointer build/archive.json --out archive"
   },
   {
    "uses": "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
    "with": {
     "name": "apk-amd64",
     "path": "apk"
    }
   },
   {
    "uses": "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
    "with": {
     "name": "apk-arm64",
     "path": "apk"
    }
   },
   {
    "name": "assemble both images and the archives",
    "run": "bash .github/scripts/build.sh image"
   },
   {
    "name": "install grype (pinned by checksum)",
    "run": "bash bin/install-scanner.sh grype"
   },
   {
    "name": "install osv-scanner (pinned by checksum)",
    "run": "bash bin/install-scanner.sh osv-scanner"
   },
   {
    "name": "make a tar of every variant and platform child",
    "run": "set -euo pipefail\nmkdir -p /tmp/arc\n: > /tmp/refs.txt\nfor v in production fips; do\n  for arch in amd64 arm64; do\n    ref=\"ghcr.io/fosterstack/cache:cand-${v}-${arch}\"\n    tag=\"${ref##*:}\"\n    ./bin/layout-archive.sh \"out/${v}\" \"${arch}\" \"/tmp/arc/${tag}.tar\" \"${ref}\" > \"/tmp/arc/${tag}.id\"\n    echo \"${ref}\" >> /tmp/refs.txt\n  done\ndone\ncat /tmp/refs.txt /tmp/arc/*.id"
   },
   {
    "name": "Grype scan every image tar and every archive",
    "run": "set -euo pipefail\ngrype db update >/dev/null 2>&1 || true\necho \"## Grype\" >> \"$GITHUB_STEP_SUMMARY\"\ng() { ./bin/grype-scan.sh \"$1\" \"$2\"; }\nrc=0   # a finding in one image must not hide the rest: every target is scanned\nwhile read -r ref; do\n  tag=\"${ref##*:}\"\n  EXPECT_IMAGE_ID=\"$(awk '{print $4}' \"/tmp/arc/${tag}.id\")\" \\\n    g \"docker-archive:/tmp/arc/${tag}.tar\" \"${tag}\" || rc=1\ndone < /tmp/refs.txt\nfor a in dist/*.tar.gz; do g \"file:${a}\" \"${a#dist/}\" || rc=1; done\nexit \"$rc\""
   },
   {
    "name": "OSV-Scanner every image tar and the Go modules",
    "run": "set +e -uo pipefail   # every target is scanned before the verdict\necho \"## OSV-Scanner\" >> \"$GITHUB_STEP_SUMMARY\"\nrc=0\no() { # <label> <variant> <platform> <image|source> <path>...: a finding the published VEX does not except fails; a scanner error or an empty inventory is a scan that did not run\n  local label=$1 variant=$2 platform=$3 kind=$4 c n f flags=(); shift 4\n  [ \"$kind\" != image ] || flags=(--archive)\n  osv-scanner scan \"$kind\" \"${flags[@]}\" --all-vulns --all-packages --format json \"$@\" > /tmp/osv.json; c=$?\n  n=$(jq '[.results[]?.packages[]?] | length' /tmp/osv.json 2>/dev/null) || n=0\n  f=$(jq '[.results[]?.packages[]?.vulnerabilities[]?] | length' /tmp/osv.json 2>/dev/null) || f=0\n  if [ \"$c\" -ne 0 ] && [ \"$c\" -ne 1 ]; then echo \"::error::osv-scanner could not scan ${label} (exit ${c})\" >&2; rc=2; return; fi\n  if [ \"${n:-0}\" -eq 0 ]; then echo \"::error::osv-scanner found no packages in ${label}\" >&2; rc=2; return; fi\n  echo \"- ${label}: ${n} packages, ${f} findings, exit ${c}\" >> \"$GITHUB_STEP_SUMMARY\"\n  # osv-scanner can list a finding and still exit 0, and it cannot read VEX: any finding, or an exit 1, is judged against the published VEX, as at release (bin/check-scan.sh)\n  if [ \"$c\" -eq 1 ] || [ \"${f:-0}\" -gt 0 ]; then\n    if ! python3 bin/check-osv-vex.py --vex .vex/fosterstack-cache.openvex.json --report /tmp/osv.json ${variant:+--variant \"$variant\"} ${platform:+--platform \"$platform\"}; then\n      echo \"::error::osv-scanner: ${label} has findings the published VEX does not except\" >&2\n      jq -r '.results[]?.packages[]? | select((.vulnerabilities // []) | length > 0) | \"  \" + .package.name + \"@\" + .package.version + \": \" + ([.vulnerabilities[].id] | join(\" \"))' /tmp/osv.json >&2\n      [ \"$rc\" -eq 0 ] && rc=1\n    fi\n  fi\n}\nwhile read -r ref; do\n  tag=\"${ref##*:}\"   # cand-<variant>-<arch>\n  v=\"${tag#cand-}\"\n  o \"${tag}\" \"${v%-*}\" \"linux/${tag##*-}\" image \"/tmp/arc/${tag}.tar\"\ndone < /tmp/refs.txt\no \"go.mod\" \"\" \"\" source go.mod   # one call per module: a module with an empty inventory fails on its own\no \"tools/requirements/go.mod\" \"\" \"\" source tools/requirements/go.mod\nexit \"$rc\"\n"
   },
   {
    "name": "the -fips image refuses a TLS 1.2 handshake without EMS",
    "run": "set -euo pipefail\njq -n --arg p \"$(cat out/production.digest)\" --arg f \"$(cat out/fips.digest)\" '{\"image-production\": $p, \"image-fips\": $f}' > \"$RUNNER_TEMP/digests.json\"\nbash bin/check-fips.sh --images out --digests \"$RUNNER_TEMP/digests.json\" --out \"$RUNNER_TEMP/fips-check\"\n"
   },
   {
    "name": "push the candidate images to the private package",
    "if": "${{ !startsWith(github.ref_name, 'dependabot/') }}",
    "env": {
     "REGISTRY_TOKEN": "${{ github.token }}"
    },
    "run": "set -euo pipefail\nversion=$(bash .github/scripts/version.sh)\nskopeo login ghcr.io -u \"$GITHUB_ACTOR\" --password-stdin <<< \"$REGISTRY_TOKEN\"\nskopeo copy --all \"oci:out/production\" \"docker://${PACKAGE}:${version}\"\nskopeo copy --all \"oci:out/fips\" \"docker://${PACKAGE}:${version}-fips\"\n"
   },
   {
    "name": "create the candidate's git tag",
    "if": "${{ !startsWith(github.ref_name, 'dependabot/') }}",
    "env": {
     "GH_TOKEN": "${{ github.token }}"
    },
    "run": "v=$(bash .github/scripts/version.sh)\nif ! out=$(gh api -X POST \"repos/$GITHUB_REPOSITORY/git/refs\" -f ref=\"refs/tags/$v\" -f sha=\"$GITHUB_SHA\" 2>&1); then\n  case $out in *\"Reference already exists\"*) ;; *)\n    tip=$(gh api \"repos/$GITHUB_REPOSITORY/git/ref/heads/$GITHUB_REF_NAME\" --jq .object.sha) || { echo \"$out\" >&2; exit 1; }\n    [ \"$tip\" != \"$GITHUB_SHA\" ] || { echo \"$out\" >&2; exit 1; }\n    echo \"::notice::tag $v not created: the create was refused ($out) and $GITHUB_REF_NAME has moved past $GITHUB_SHA\"; exit 0 ;; esac\n  have=$(gh api \"repos/$GITHUB_REPOSITORY/git/ref/tags/$v\" --jq .object.sha)\n  [ \"$have\" = \"$GITHUB_SHA\" ] || { echo \"tag $v exists at $have, not $GITHUB_SHA\" >&2; exit 1; }\nfi\n"
   }
  ]
 },
 "shape": {
  "build": {
   "name": "build (${{ matrix.chip }})",
   "if": "join(github.event.commits.*.id, '') != ''",
   "runs-on": "${{ matrix.runner }}",
   "strategy": {
    "fail-fast": "false",
    "matrix": {
     "include": [
      {
       "chip": "amd64",
       "runner": "ubuntu-24.04"
      },
      {
       "chip": "arm64",
       "runner": "ubuntu-24.04-arm"
      }
     ]
    }
   },
   "permissions": {
    "contents": "read",
    "security-events": "write"
   }
  },
  "candidate": {
   "name": "candidate",
   "needs": "build",
   "if": "join(github.event.commits.*.id, '') != '' && github.ref_name != 'main'",
   "runs-on": "ubuntu-24.04",
   "permissions": {
    "contents": "write",
    "packages": "write"
   },
   "env": {
    "PACKAGE": "ghcr.io/fosterstack/cache-candidates"
   }
  }
 }
}
''')
# the FIPS module version is guarded by refresh-inputs-test.sh; this suite judges pins and shape, so the snapshot takes the version from the file under test
_fips = re.search(r"GOFIPS140=(v[0-9][0-9.]*)", _text)
if not _fips:
    bad.append("ci.yml has no GOFIPS140=v<version> to take the FIPS module version from")
for _j_ in JUDGED["steps"].values():
    for _s_ in _j_:
        if "run" in _s_:
            _s_["run"] = _s_["run"].replace("@FIPS@", _fips.group(1) if _fips else "@FIPS@")
JUDGED_STEPS, JUDGED_SHAPE = JUDGED["steps"], JUDGED["shape"]
for jid, want_steps in JUDGED_STEPS.items():
    sj = d.get("jobs", {}).get(jid)
    if not isinstance(sj, dict):
        bad.append(f"the job {jid} is missing")
        continue
    got_shape = {k: v for k, v in sj.items() if k != "steps"}
    if got_shape != JUDGED_SHAPE[jid]:
        bad.append(f"the {jid} job is not exactly {JUDGED_SHAPE[jid]} apart from its steps (REQ-CI-001, REQ-CI-005: name, runs-on, needs, if, strategy and outputs as judged)")
    got = sj.get("steps", [])
    if [_by_shape(st) for st in got] != [_by_shape(st) for st in want_steps]:
        have = [_by_shape(st).get("name") or st.get("uses") for st in got]
        want_n = [_by_shape(st).get("name") or st.get("uses") for st in want_steps]
        why = [f"missing {n}" for n in want_n if n not in have] + [f"unexpected {n}" for n in have if n not in want_n]
        if not why:      # the same names: say which step differs and in which keys
            for _i, (_g, _w) in enumerate(zip(got, want_steps)):
                _keys = sorted(k for k in set(_g) | set(_w) if _by_shape(_g).get(k) != _by_shape(_w).get(k))
                if _keys:
                    _nm = _g.get("name") or _g.get("uses")
                    bad.append(f"the {jid} step {_i + 1} ({_nm}) differs in: {', '.join(_keys)}")
                    break
            else:
                bad.append(f"the {jid} steps are not exactly the judged list (same steps, other number or order)")
        else:
            bad.append(f"the {jid} steps are not exactly the judged list ({'; '.join(why)})")
# the ci job's actions are judged on their own, so the job cannot borrow another's: every action step is one of the judged list's
JUDGED_ACTIONS = [_by_shape(st) for st in JUDGED_STEPS["build"] if "uses" in st]
for _i, st in enumerate(steps_):
    if "uses" in st and _by_shape(st) not in JUDGED_ACTIONS:
        bad.append(f"the ci step {_i + 1} ({st.get('name') or st['uses']}) is not a judged action step")

PROTECTED = ("allowlist", "allowlist-chain", "ci (amd64)", "ci (arm64)", "candidate")   # candidate: the third required check (v0.4 part 2), made by the job candidate alone
# the protected check names belong to their jobs alone: no other job of this workflow may produce a check run with such a name (a job named
# `allowlist-chain` that succeeds after the real one failed satisfies the patch release wait, which accepts any success with the matching name), and no job
# name may be an expression or come from a matrix (its rendered name cannot be judged).
def name_disjoint(nm):   # a literal name is compared as it is; an expression name may hold only plain `${{ matrix.a.b }}` tokens and must keep a
    nm = str(nm)        # literal space or `(` around them (no protected name has either); any other `${{` is refused, never parsed
    if "${{" not in nm:
        return True
    rest = re.sub(r"\$\{\{ *matrix(\.[A-Za-z_][A-Za-z0-9_]*)+ *\}\}", "", nm)
    return "${{" not in rest and "}}" not in rest and bool(re.search(r"[ (]", rest))
def writes_checks(perm):   # GITHUB_TOKEN authenticates as the Actions app (integration 15368): checks: write can publish a check with a protected name
    return perm == "write-all" or (isinstance(perm, dict) and perm.get("checks") == "write")
for jid_, j_ in d.get("jobs", {}).items():
    if not isinstance(j_, dict):
        continue
    nm = j_.get("name", jid_)
    if jid_ not in ("ci", "candidate") and (nm in PROTECTED or jid_ in PROTECTED):
        bad.append(f"the job {jid_} produces the protected check name {nm}")
    if jid_ in ("suite-list", "suites"):
        bad.append(f"ci.yml holds the job {jid_}: the full suite's jobs live in full-suite.yml only (REQ-CI-007-AC2)")
    if jid_ not in ("ci", "candidate") and not name_disjoint(nm):
        bad.append(f"the job {jid_} has an expression name that could render as a protected check name")
    if writes_checks(j_.get("permissions")):
        bad.append(f"the job {jid_} can write checks with the Actions token (it could publish a check run under a protected name)")
if writes_checks(d.get("permissions")):
    bad.append("the workflow can write checks with the Actions token (it could publish a check run under a protected name)")
# and no other workflow file may carry such a job either; an unreadable or
# unparseable workflow file is refused, since its job names cannot be judged
_wdir = os.environ["PIN_WIRING_WORKFLOWS_DIR"]
for _f in sorted(os.listdir(_wdir)):
    if not _f.endswith((".yml", ".yaml")) or _f == "ci.yml":
        continue
    try:
        _w = yaml.load(open(os.path.join(_wdir, _f)).read(), Loader=yaml.BaseLoader)
        _jobs = (_w or {}).get("jobs") or {}
        if not isinstance(_jobs, dict):
            raise ValueError("jobs is not a mapping")
    except Exception as e:
        bad.append(f"the workflow {_f} cannot be read ({type(e).__name__}), so its job names cannot be judged")
        continue
    if "permissions" not in (_w or {}):   # omitted permissions inherit the repository default, which may include checks: write
        bad.append(f"{_f}: no workflow-level `permissions` (an omitted block inherits repository defaults that may allow writing checks)")
    for _jid, _j in _jobs.items():
        _nm = _j.get("name", _jid) if isinstance(_j, dict) else _jid
        if (_jid in PROTECTED or _nm in PROTECTED) and not (_f == "full-suite.yml" and _jid == _nm == "allowlist-chain"):   # the gate lives there, judged by fsjudge
            bad.append(f"{_f}: the job {_jid} takes the protected check name {_nm if _nm in PROTECTED else _jid}")
        elif not name_disjoint(_nm):
            bad.append(f"{_f}: the job {_jid} has an expression name that could render as a protected check name")
        if isinstance(_j, dict) and writes_checks(_j.get("permissions")):
            bad.append(f"{_f}: the job {_jid} can write checks with the Actions token")
    if writes_checks((_w or {}).get("permissions")):
        bad.append(f"{_f}: the workflow can write checks with the Actions token")
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}

# the jobs of full-suite.yml that this judge takes: suite-list, suites and allowlist-chain (REQ-CI-007-AC2, REQ-CI-001, REQ-CI-005). The workflow runs on a schedule and on workflow_dispatch
# only, so a job carries no event condition but the gate's `always()` (a gate skipped by a condition counts as passed, and a `push` condition would skip every run).
fsjudge() { python3 - "$1" <<'PY'
import sys, os, yaml
# cheap pre-parse, BEFORE any structure is built: a token scan is linear and expands nothing, so an
# anchor/alias bomb cannot hang the judge
_text = open(sys.argv[1]).read()
_n = 0
for _t in yaml.scan(_text, Loader=yaml.BaseLoader):
    _n += 1
    if isinstance(_t, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken)):
        print("the workflow uses a YAML anchor or alias"); sys.exit(1)
    if _n > 200000:
        print("the workflow is implausibly large"); sys.exit(1)
# a duplicate mapping key silently keeps the LAST value in the parsed structure: refuse it anywhere in the file
_dups = []
def _walk(n, path):
    if isinstance(n, yaml.MappingNode):
        seen = set()
        for k, v in n.value:
            kk = k.value if isinstance(k, yaml.ScalarNode) else None
            if kk in seen:
                _dups.append(path + "/" + str(kk))
            seen.add(kk)
            _walk(v, path + "/" + str(kk))
    elif isinstance(n, yaml.SequenceNode):
        for i, v in enumerate(n.value):
            _walk(v, path + "/" + str(i))
_walk(yaml.compose(_text, Loader=yaml.BaseLoader), "")
if _dups:
    print("the workflow has duplicate YAML key(s): " + ", ".join(_dups[:5])); sys.exit(1)
d = yaml.load(_text, Loader=yaml.BaseLoader)   # every scalar a string, as GitHub reads it
bad = []
import json, re
for k in sorted(set(d) - {"name", "on", "permissions", "jobs", "concurrency"}):
    bad.append(f"the workflow sets `{k}`")
if d.get("concurrency") != {"group": "${{ format('full-suite-{0}-{1}', github.run_id, github.run_attempt) }}", "cancel-in-progress": "false"}:
    bad.append("the workflow's concurrency is not the reviewed block (a group of its own per run and attempt, never cancelled)")
if d.get("permissions") != {"contents": "read"}:
    bad.append("the workflow permissions are not exactly {contents: read}")
on = d.get("on", {})
if not isinstance(on, dict) or sorted(on) != ["schedule", "workflow_dispatch"] or on["workflow_dispatch"] != "" or not isinstance(on["schedule"], list) or len(on["schedule"]) != 1:
    bad.append("full-suite.yml's events are not exactly one schedule and workflow_dispatch (no push, no pull_request, no merge_group, no workflow_call)")
if "defaults" in d or "env" in d:
    bad.append("the workflow sets `defaults` or `env`")
hooks = ("BASH_ENV", "GITHUB_ENV", "GITHUB_PATH")
risky = {"BASH_ENV", "ENV", "PATH", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "SHELLOPTS", "BASHOPTS", "PS4", "IFS",
         "PROMPT_COMMAND", "CDPATH", "GLOBIGNORE", "TMPDIR", "HOME", "XDG_CONFIG_HOME"}
def is_risky(k):
    return k in risky or re.match(r"(GIT_|GITHUB_|LD_|DYLD_|PYTHON|BASH_|RUNNER_)", k) is not None
_PINNED_ACTIONS = ("actions/checkout", "actions/setup-go", "actions/setup-python")
for _jid, _j in (d.get("jobs") or {}).items():
    if not isinstance(_j, dict):
        continue
    _nm = _j.get("name", _jid)
    if _jid != "allowlist-chain" and ("allowlist-chain" in (_jid, _nm) or "allowlist" in (_jid, _nm)):   # the protected names belong to their jobs alone
        bad.append(f"the job {_jid} produces the protected check name {_nm}")
    if "concurrency" in _j:
        bad.append(f"the job {_jid} has `concurrency`")
    if "defaults" in _j or "continue-on-error" in _j:
        bad.append(f"the job {_jid} has `defaults` or `continue-on-error`")
    for h in hooks:
        if h in json.dumps(_j):
            bad.append(f"the job {_jid} mentions {h}")
    for where, env in [(f"the job {_jid}", _j.get("env"))] + [(f"step {i} of {_jid}", st.get("env")) for i, st in enumerate(_j.get("steps") or []) if isinstance(st, dict)]:
        if isinstance(env, dict):
            for k in sorted(k for k in env if is_risky(k)):
                bad.append(f"{where} sets env {k}")
    for _i, _st_ in enumerate(_j.get("steps") or []):
        if isinstance(_st_, dict) and "continue-on-error" in _st_:
            bad.append(f"the job {_jid} has a step with `continue-on-error` ({_st_.get('name') or _st_.get('uses') or _st_.get('run')})")
        _u = _st_.get("uses") if isinstance(_st_, dict) else None
        if _u is not None and not (isinstance(_u, str) and re.fullmatch(r"(%s)@[^@]+" % "|".join(map(re.escape, _PINNED_ACTIONS)), _u)):
            bad.append(f"the {_jid} step {_i + 1} ({_st_.get('name') or _u}) uses an action that is not one of full-suite.yml's")
def norm(r):  # drop comment lines; the command text itself must match exactly. A comment line is one whose first
    # character after ONLY spaces and tabs is `#` (bash's rule; Python's str.strip/lstrip/splitlines also
    # treat U+00A0, U+3000, U+2028 ... as whitespace or line ends, which bash does not)
    return "\n".join(l for l in (r or "").strip(" \t\n").split("\n") if not l.lstrip(" \t").startswith("#"))
def odd_chars(r):  # anything but printable ASCII, tab and newline in a protected run string
    return sorted({hex(ord(c)) for c in (r or "") if not (c in "\t\n" or " " <= c <= "~")})
for _jid in ("suite-list", "suites", "allowlist-chain"):
    for st in (d.get("jobs", {}).get(_jid) or {}).get("steps") or []:
        if not isinstance(st, dict):
            continue
        if odd_chars(st.get("run")):
            bad.append(f"a run text of the {_jid} job has non-ASCII or control characters {odd_chars(st.get('run'))}")
        if "${{" in (st.get("run") or ""):   # raw text, comment lines included: an expression is rendered before bash sees it
            bad.append(f"a run text of the {_jid} job contains a `${{{{` expression")
def _by_shape(st):
    """A step with `uses: name@<ref>` stands for every ref of that action: the ref is a pin, not job shape. The
    action name stays compared; the stand-in is a tuple, which no YAML scalar can equal."""
    u = st.get("uses")
    if isinstance(u, str) and u.count("@") == 1:
        st = dict(st, uses=(u.partition("@")[0], "@ref"))
    if "run" in st:
        st = dict(st, run=norm(st["run"]))
    if st.get("id") == "list" or "SUITE" in (st.get("env") or {}):   # the list step and the leg: run text (and the leg's name) are judged by ci-suites-matrix-test.sh
        st = dict(st, run="<judged elsewhere>", **({"name": "<judged elsewhere>"} if "SUITE" in (st.get("env") or {}) else {}))
    return st
JUDGED = json.loads(r'''{
 "steps": {
  "suite-list": [
   {
    "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    "with": {
     "persist-credentials": "false"
    }
   },
   {
    "id": "list",
    "run": "<judged elsewhere>"
   }
  ],
  "suites": [
   {
    "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    "with": {
     "fetch-depth": "0"
    }
   },
   {
    "name": "set up Python",
    "uses": "actions/setup-python@5fda3b95a4ea91299a34e894583c3862153e4b97",
    "with": {
     "python-version": "3.12"
    }
   },
   {
    "name": "set up Go (the suites that run the real go, whose cases fail in CI when Go is missing)",
    "uses": "actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e",
    "with": {
     "go-version": "1.27.4"
    }
   },
   {
    "name": "pin pip (hash-checked)",
    "run": "python3 -m pip install --quiet --require-hashes --only-binary=:all: -r .github/agent/pip-requirements.txt\npython3 -m pip --version"
   },
   {
    "name": "the hash-pinned test requirements (PyYAML, which the wiring suites read the workflows with, and the report lint's cmark-gfm)",
    "run": "python3 -m pip install --quiet --require-hashes --only-binary=:all: -r .github/agent/test-requirements.txt"
   },
   {
    "name": "install the pinned grype (the suites that run the real scanner)",
    "if": "${{ matrix.suite == 'vex-scope-test.sh' || matrix.suite == 'vex-both-scanners-test.sh' }}",
    "run": "./bin/install-scanner.sh grype"
   },
   {
    "name": "install the pinned cosign and crane (the suite that runs the real binaries)",
    "if": "${{ matrix.suite == 'release-referrer-verify-test.sh' }}",
    "run": "./bin/install-scanner.sh cosign\n./bin/install-scanner.sh crane"
   },
   {
    "name": "<judged elsewhere>",
    "env": {
     "SUITE": "${{ matrix.suite }}"
    },
    "run": "<judged elsewhere>"
   }
  ],
  "allowlist-chain": [
   {
    "name": "every suite succeeded (a failed, skipped, cancelled or missing result fails)",
    "env": {
     "RESULT": "${{ needs.suites.result }}"
    },
    "run": "[ \"$RESULT\" = success ] || { echo \"the suites did not all succeed: [$RESULT]\"; exit 1; }"
   }
  ]
 },
 "shape": {
  "suite-list": {
   "name": "suite-list",
   "runs-on": "ubuntu-latest",
   "outputs": {
    "suites": "${{ steps.list.outputs.suites }}"
   }
  },
  "suites": {
   "name": "suites (${{ matrix.suite }})",
   "needs": "suite-list",
   "runs-on": "ubuntu-latest",
   "strategy": {
    "fail-fast": "false",
    "matrix": {
     "suite": "${{ fromJSON(needs.suite-list.outputs.suites) }}"
    }
   }
  },
  "allowlist-chain": {
   "name": "allowlist-chain",
   "runs-on": "ubuntu-latest",
   "needs": [
    "suites"
   ],
   "if": "always()"
  }
 }
}''')
JUDGED_STEPS, JUDGED_SHAPE = JUDGED["steps"], JUDGED["shape"]
for jid, want_steps in JUDGED_STEPS.items():
    sj = d.get("jobs", {}).get(jid)
    if not isinstance(sj, dict):
        bad.append(f"the job {jid} is missing")
        continue
    got_shape = {k: v for k, v in sj.items() if k != "steps"}
    if jid == "allowlist-chain" and got_shape.get("if") == "${{ always() }}":
        got_shape["if"] = "always()"      # the same condition, in its expression form
    if got_shape != JUDGED_SHAPE[jid]:
        bad.append(f"the {jid} job is not exactly {JUDGED_SHAPE[jid]} apart from its steps (REQ-CI-001, REQ-CI-005: name, runs-on, needs, if, strategy and outputs as judged)")
    got = sj.get("steps", [])
    if [_by_shape(st) for st in got] != [_by_shape(st) for st in want_steps]:
        have = [_by_shape(st).get("name") or st.get("uses") for st in got]
        want_n = [_by_shape(st).get("name") or st.get("uses") for st in want_steps]
        why = [f"missing {n}" for n in want_n if n not in have] + [f"unexpected {n}" for n in have if n not in want_n]
        if not why:      # the same names: say which step differs and in which keys
            for _i, (_g, _w) in enumerate(zip(got, want_steps)):
                _keys = sorted(k for k in set(_g) | set(_w) if _by_shape(_g).get(k) != _by_shape(_w).get(k))
                if _keys:
                    _nm = _g.get("name") or _g.get("uses")
                    bad.append(f"the {jid} step {_i + 1} ({_nm}) differs in: {', '.join(_keys)}")
                    break
            else:
                bad.append(f"the {jid} steps are not exactly the judged list (same steps, other number or order)")
        else:
            bad.append(f"the {jid} steps are not exactly the judged list ({'; '.join(why)})")
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}

# PR B (read-back approved by the advisor, Oct 23; Fable ruling of record cache#703): the pull-request gate's govulncheck check installs the pinned Go, installs
# govulncheck, and runs bin/check-govulncheck.py by its fixed path on the repository's scanner list. Since v0.4 these are three consecutive steps of the job ci, each only on amd64 (`if: matrix.chip == 'amd64'`, keys name, if, run
# and nothing else), after the checkout and setup-go; the job keeps contents: read (and security-events: write for CodeQL) and holds no secret, id-token or environment.
# It is defined BEFORE judge mode because the trusted gate (which re-runs main's copy of this script over the PR head) runs it there too (REQ-REL-004-AC1; the scan is REQ-CHAIN-006-AC18).
gvgate_judge() { # gvgate_judge CIYML : exit 0 when the govulncheck steps of the job ci are exactly the Check-equivalent form
  python3 - "$1" <<'PY'
import sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)
j = (d.get("jobs") or {}).get("build")
if not isinstance(j, dict): sys.exit(1)
bad = []
if j.get("name") != "build (${{ matrix.chip }})": bad.append("name")
if j.get("permissions") != {"contents": "read", "security-events": "write"}: bad.append("permissions")
if set(j) - {"name", "if", "runs-on", "strategy", "permissions", "steps"}: bad.append("job keys")
steps = j.get("steps") or []
if not steps or not str(steps[0].get("uses", "")).startswith("actions/checkout@"): bad.append("checkout step")
if len(steps) < 2 or not str(steps[1].get("uses", "")).startswith("actions/setup-go@") or set(steps[1]) - {"uses", "with"}: bad.append("setup-go step")
want = ["bash bin/install-scanner.sh go", "bash bin/install-scanner.sh govulncheck", 'python3 -I -B bin/check-govulncheck.py --scanners .github/policy/scanners.json --out "$RUNNER_TEMP/gv"']
# v0.4 part 2: the build steps at the end of the job install Go once more, for both chips (bash bin/install-scanner.sh go without the amd64 condition); the gate's own three steps are the ones with the amd64 condition
at = [i for i, s in enumerate(steps) if s.get("run") in want and s.get("if") == "matrix.chip == 'amd64'"]
if [steps[i].get("run") for i in at] != want or at != list(range(at[0], at[0] + 3)): bad.append("the three steps are not exactly the installer, the install and the script, consecutive")
else:
    for i in at:
        if set(steps[i]) - {"name", "if", "run"} or steps[i].get("if") != "matrix.chip == 'amd64'": bad.append("step keys or chip condition")
sys.exit(1 if bad else 0)
PY
}
# judge mode, for the trusted review gate: judge the ci.yml and the full-suite.yml of one commit of the current repo, read as git
# objects (never checked out, never run), and nothing else
if [ -n "${PIN_WIRING_JUDGE_GIT:-}" ]; then
  git show "${PIN_WIRING_JUDGE_GIT}:.github/workflows/ci.yml" > "$work/head-ci.yml" || { echo "pin-wiring: no ci.yml at ${PIN_WIRING_JUDGE_GIT}" >&2; exit 1; }
  mkdir -p "$work/head-wf"
  for wf in $(git ls-tree --name-only "${PIN_WIRING_JUDGE_GIT}" .github/workflows/ | sed 's|.*/||'); do   # every workflow of the commit, as git objects
    git show "${PIN_WIRING_JUDGE_GIT}:.github/workflows/$wf" > "$work/head-wf/$wf" || { echo "pin-wiring: cannot read workflow $wf" >&2; exit 1; }
  done
  PIN_WIRING_WORKFLOWS_DIR="$work/head-wf" judge "$work/head-ci.yml" || exit 1
  [ -f "$work/head-wf/full-suite.yml" ] || { echo "pin-wiring: no full-suite.yml at ${PIN_WIRING_JUDGE_GIT}" >&2; exit 1; }
  fsjudge "$work/head-wf/full-suite.yml" || exit 1
  gvgate_judge "$work/head-ci.yml" || { echo "pin-wiring: the govulncheck job of the head's ci.yml is not the Check-equivalent form (REQ-REL-004-AC1)" >&2; exit 1; }
  exit 0
fi

case_on() {  # case_on <workflow file> <judge function> <name> <expect ok|bad> <python edit of the parsed copy, or empty>
  local wf=$1 jf=$2; shift 2
  local f="$work/$1.yml"
  cp "$here/.github/workflows/$wf" "$f"
  # an edit that cannot apply (its step is missing) is a failed case, not an aborted run
  if [ -n "$3" ]; then python3 - "$f" "$3" 2> /dev/null <<'PY' || { failn=$((failn+1)); echo "FAIL $1 → the edit did not apply"; return 0; }
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False)
PY
  fi
  if out=$($jf "$f"); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS $1 → $got ($out)"
  else failn=$((failn+1)); echo "FAIL $1 → $got, want $2 ($out)"; fi
}
case_() { case_on ci.yml judge "$@"; }
case_fs() { case_on full-suite.yml fsjudge "$@"; }

# case_msg <name> <python edit> <text>: the judge refuses the copy and its message holds the text
case_msg_on() {  # case_msg_on <workflow file> <judge function> <name> <python edit> <text>
  local wf=$1 jf=$2; shift 2
  local f="$work/$1.yml"
  cp "$here/.github/workflows/$wf" "$f"
  python3 - "$f" "$2" <<'PY'
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False)
PY
  if out=$($jf "$f"); then got=ok; else got=bad; fi
  if [ "$got" = bad ] && grep -qF -- "$3" <<<"$out"; then pass=$((pass+1)); echo "PASS $1 → bad, names: $3"
  else failn=$((failn+1)); echo "FAIL $1 → $got, want bad naming: $3 ($out)"; fi
}
case_msg() { case_msg_on ci.yml judge "$@"; }
case_msg_fs() { case_msg_on full-suite.yml fsjudge "$@"; }

steps='d["jobs"]["build"]["steps"]'
# a second job added to a copy, to hold a step moved or copied out of the job ci, or an env, name or permission judged on any job but ci
EXTRA="d['jobs']['extra'] = {'runs-on': 'ubuntu-24.04', 'steps': []}; "

# a counting step of ci.yml, by the file name of the suite it runs (its run is `bash PATH`)
cnt() { echo "[s for j in d['jobs'].values() for s in (j.get('steps') or []) if (s.get('run') or '').strip().startswith('bash ') and (s.get('run') or '').strip().endswith('/$1')][0]"; }
CW=$(cnt check-file-allowlist-test.sh)
case_ the-real-hygiene      ok  ""
case_fs the-real-full-suite ok  ""
# the event part of full-suite.yml (REQ-CI-007-AC4): one schedule and workflow_dispatch, nothing else
case_fs full-suite-push-trigger         bad "d['on']['push'] = {'branches': ['main']}"
case_fs full-suite-pull-request-trigger bad "d['on']['pull_request'] = ''"
case_fs full-suite-merge-group-trigger  bad "d['on']['merge_group'] = {'types': ['checks_requested']}"
case_fs full-suite-workflow-call-trigger bad "d['on']['workflow_call'] = {}"
case_fs full-suite-schedule-gone        bad "d['on'].pop('schedule')"
case_fs full-suite-dispatch-gone        bad "d['on'].pop('workflow_dispatch')"
case_fs full-suite-second-schedule      bad "d['on']['schedule'].append({'cron': '0 0 * * *'})"
case_fs full-suite-permissions-widened  bad "d['permissions'] = {'contents': 'write'}"
case_fs full-suite-concurrency-shared   bad "d['concurrency'] = {'group': 'full-suite', 'cancel-in-progress': 'true'}"
# REQ-CI-005: a counting step is exactly `bash PATH`; any other form of the line is refused
case_ count-step-plain-ok           ok  "w = $CW; w['run'] = 'bash bin/check-file-allowlist-test.sh'"
case_ count-step-devnull-added      bad "w = $CW; w['run'] = 'bash bin/check-file-allowlist-test.sh </dev/null'"
case_ count-step-other-path         bad "w = $CW; w['run'] = 'bash .github/agent/tests/govulncheck-fixtures-test.sh'"
case_ count-step-or-true            bad "w = $CW; w['run'] = 'bash bin/check-file-allowlist-test.sh || true'"
case_ count-step-wrapper            bad "w = $CW; w['run'] = 'timeout 60 bash bin/check-file-allowlist-test.sh'"
case_ count-step-twice              bad "w = $CW; w['run'] = 'bash bin/check-file-allowlist-test.sh\nbash bin/check-file-allowlist-test.sh'"
case_ count-step-if-false           bad "w = $CW; w['if'] = 'false'"
case_ count-step-continue           bad "w = $CW; w['continue-on-error'] = 'true'"
case_ count-step-env-injected       bad "w = $CW; w['run'] = 'BASH_ENV=/tmp/x bash bin/check-file-allowlist-test.sh'"
case_ count-step-copied-to-other-job bad "${EXTRA}d['jobs']['extra']['steps'].append(dict($CW))"
case_ count-step-two-suites-one-step bad "w = $CW; w['run'] = w['run'] + '\nbash .github/agent/tests/govulncheck-fixtures-test.sh'"
case_ job-if-false          bad "d['jobs']['build']['if'] = 'false'"
case_ job-if-gone           bad "d['jobs']['build'].pop('if', None)"
case_ job-if-always         bad "d['jobs']['build']['if'] = 'always()'"
case_ job-if-head-commit    bad "d['jobs']['build']['if'] = 'github.event.head_commit != null'"
case_ no-push               bad "d['on'].pop('push')"
case_ pull-request-added    bad "d['on']['pull_request'] = ''"
case_ merge-group-added     bad "d['on']['merge_group'] = {'types': ['checks_requested']}"
case_ push-main-only        bad "d['on']['push']['branches'] = ['main']"
case_ push-not-main         bad "d['on']['push']['branches'] = ['release']"
case_ push-tags             bad "d['on']['push']['tags'] = ['v*']"
case_ pr-paths-filter       bad "d['on']['pull_request'] = {'paths': ['README.md']}"
case_ pr-branches-filter    bad "d['on']['pull_request'] = {'branches': ['release']}"
case_ push-paths-filter     bad "d['on']['push']['paths'] = ['README.md']"
case_ push-paths-ignore     bad "d['on']['push']['paths-ignore'] = ['**']"
case_ job-defaults-shell    bad "d['jobs']['build']['defaults'] = {'run': {'shell': \"bash -c 'true' {0}\"}}"
case_ other-job-defaults    bad "${EXTRA}d['jobs']['extra']['defaults'] = {'run': {'shell': \"bash -c 'true' {0}\"}}"
case_ workflow-defaults     bad "d['defaults'] = {'run': {'shell': \"bash -c 'true' {0}\"}}"
case_ other-job-continue    bad "d['jobs']['build']['continue-on-error'] = 'true'"
case_ other-step-continue   bad "$steps[-1]['continue-on-error'] = 'true'"
case_ bash-env-on-job       bad "d['jobs']['build']['env'] = {'BASH_ENV': '/tmp/x.sh'}"
case_ bash-env-on-other-job bad "${EXTRA}d['jobs']['extra']['env'] = {'BASH_ENV': '/tmp/x.sh'}"
case_ shellopts-on-last-step bad "$steps[-1].setdefault('env', {})['SHELLOPTS'] = 'noexec'"
case_ path-on-workflow      bad "d['env'] = {'PATH': '/tmp/fake:/usr/bin'}"
case_ github-env-write      bad "$steps.insert(1, {'run': 'echo BASH_ENV=/tmp/x.sh >> \"\$GITHUB_ENV\"'})"
case_ github-path-write     bad "$steps.insert(1, {'run': 'echo /tmp/fake >> \"\$GITHUB_PATH\"'})"
case_ github-env-write-other-job bad "${EXTRA}d['jobs']['extra']['steps'].insert(0, {'run': 'echo BASH_ENV=/tmp/x.sh >> \"\$GITHUB_ENV\"'})"
case_ checkout-other-ref    bad "$steps[0]['with'] = {'ref': 'main'}"

# the counting steps of the job ci (REQ-CI-005): each is one step with exactly its name and its counting line and nothing else, so a pull request cannot remove, skip, rename, weaken, wrap or move it
for sfx in check-file-allowlist govulncheck-fixtures docs-snippets auditor-matrix auditor-labels version-script; do
  sel=$(cnt "$sfx-test.sh")
  case_ "$sfx-removed"  bad "$steps[:] = [s for s in $steps if s is not $sel]"
  case_ "$sfx-if"       bad "$sel['if'] = 'false'"
  case_ "$sfx-continue" bad "$sel['continue-on-error'] = 'true'"
  case_ "$sfx-or-true"  bad "$sel['run'] = $sel['run'] + ' || true'"
  case_ "$sfx-renamed"  bad "$sel['name'] = 'tests'"
  case_ "$sfx-env"      bad "$sel['env'] = {'A': 'b'}"
  case_ "$sfx-shell"    bad "$sel['shell'] = \"bash -c 'true' {0}\""
  case_ "$sfx-workdir"  bad "$sel['working-directory'] = 'bin'"
  case_ "$sfx-timeout"  bad "$sel['timeout-minutes'] = '5'"
  case_ "$sfx-twice"    bad "$steps.append(dict($sel))"
  case_ "$sfx-other-job" bad "${EXTRA}x = $sel; $steps.remove(x); d['jobs']['extra']['steps'].append(x)"
done
# the other counting step of the job: a counting step has no key but name and run, and no line may run the runner in another form (the rescan-statement suite's step went with the job requirements, C6: its suite is now a matrix leg)
for sfx in check-no-outbound; do
  sel=$(cnt "$sfx-test.sh")
  case_ "$sfx-if"       bad "$sel['if'] = 'false'"
  case_ "$sfx-continue" bad "$sel['continue-on-error'] = 'true'"
  case_ "$sfx-or-true"  bad "$sel['run'] = $sel['run'] + ' || true'"
  case_ "$sfx-env"      bad "$sel['env'] = {'A': 'b'}"
  case_ "$sfx-shell"    bad "$sel['shell'] = \"bash -c 'true' {0}\""
  case_ "$sfx-workdir"  bad "$sel['working-directory'] = 'bin'"
  case_ "$sfx-timeout"  bad "$sel['timeout-minutes'] = '5'"
  case_ "$sfx-twice"    bad "j = [j for j in d['jobs'].values() if any(s is $sel for s in (j.get('steps') or []))][0]; j['steps'].append(dict($sel))"
done

fe='[s for s in '"$steps"' if (s.get("run") or "").strip() == "bash bin/vendor-check.sh"][0]'
case_ fetch-depth-reverted      bad "$steps[0].pop('with')"
case_ fetch-depth-shallow       bad "$steps[0]['with'] = {'fetch-depth': '1'}"
case_ ci-job-renamed            bad "d['jobs']['build']['name'] = 'ci'"
case_ ci-job-unnamed            bad "d['jobs']['build'].pop('name')"
case_ ci-job-renamed-protected  bad "d['jobs']['build']['name'] = 'allowlist'"

case_ insert-update-index-step  bad "$steps.insert(2, {'run': 'git update-index --force-remove -- .snyk'})"
case_ insert-update-ref-step    bad "$steps.insert(2, {'run': 'git update-ref refs/remotes/origin/main HEAD'})"
case_ insert-update-ref-first   bad "$steps.insert(1, {'run': 'git update-ref refs/remotes/origin/main HEAD'})"
case_ insert-script-overwrite   bad "$steps.insert(2, {'run': 'echo true > bin/check-file-allowlist.sh'})"
case_ insert-step-before-checkout bad "$steps.insert(0, {'run': 'true'})"
case_ insert-step-at-the-end    bad "$steps.append({'run': 'true'})"
case_ job-env-shellopts         bad "d['jobs']['build']['env'] = {'SHELLOPTS': 'noexec'}"
case_ wf-env-shellopts          bad "d['env'] = {'SHELLOPTS': 'noexec'}"
case_ step-env-shellopts        bad "$steps[3]['env'] = {'SHELLOPTS': 'noexec'}"
case_ job-env-head-ref          bad "d['jobs']['build']['env'] = {'GITHUB_HEAD_REF': 'auditor/x'}"
case_ wf-env-head-ref           bad "d['env'] = {'GITHUB_HEAD_REF': 'auditor/x'}"
case_ step-env-head-ref         bad "$steps[3].setdefault('env', {})['GITHUB_HEAD_REF'] = 'auditor/x'"
case_ job-env-repository        bad "d['jobs']['build']['env'] = {'GITHUB_REPOSITORY': 'x/y'}"
case_ wf-env-repository         bad "d['env'] = {'GITHUB_REPOSITORY': 'x/y'}"
case_ step-env-repository       bad "$steps[3].setdefault('env', {})['GITHUB_REPOSITORY'] = 'x/y'"
case_ job-env-index-file        bad "d['jobs']['build']['env'] = {'GIT_INDEX_FILE': '/tmp/i'}"
case_ wf-env-index-file         bad "d['env'] = {'GIT_INDEX_FILE': '/tmp/i'}"
case_ step-env-index-file       bad "$steps[3].setdefault('env', {})['GIT_INDEX_FILE'] = '/tmp/i'"
case_ job-container             bad "d['jobs']['build']['container'] = 'debian:12'"
case_ job-services              bad "d['jobs']['build']['services'] = {'x': {'image': 'y'}}"
case_ job-strategy              bad "d['jobs']['build']['strategy'] = {'matrix': {'a': ['1']}}"
case_ job-defaults-run          bad "d['jobs']['build']['defaults'] = {'run': {'working-directory': 'bin'}}"
case_ ps4-ifs-prompt            bad "d['jobs']['build']['env'] = {'IFS': 'x'}"
case_ ld-preload-step           bad "$steps[4]['env'] = {'LD_PRELOAD': '/tmp/x.so'}"
case_ ld-preload-other-job      bad "d['jobs']['build']['steps'][-1]['env'] = {'LD_PRELOAD': '/tmp/x.so'}"

# the suite guard step of the job ci (an `if` or an `env` on purpose, or the guard's own regressions): every key and value is judged
for g in "suite-guard.sh files"; do
  gs="[s for s in $steps if '$g' in (s.get('run') or '')][0]"; gn=${g// /-}
  case_ "guard-$gn-removed"  bad "$steps[:] = [s for s in $steps if '$g' not in (s.get('run') or '')]"
  case_ "guard-$gn-if"       bad "$gs['if'] = 'false'"
  case_ "guard-$gn-env"      bad "$gs['env'] = {'A': '0'}"
  case_ "guard-$gn-or-true"  bad "$gs['run'] = $gs['run'] + ' || true'"
  case_ "guard-$gn-renamed"  bad "$gs['name'] = 'guard'"
  case_ "guard-$gn-shell"    bad "$gs['shell'] = \"bash -c 'true' {0}\""
  case_ "guard-$gn-continue" bad "$gs['continue-on-error'] = 'true'"
  case_ "guard-$gn-moved"    bad "${EXTRA}x = $gs; $steps.remove(x); d['jobs']['extra']['steps'].append(x)"
done

# the suites matrix of full-suite.yml (REQ-CI-005-AC2, REQ-CI-007-AC2): the structure of the list job and of the legs (the run text of the list step and of the leg is judged by ci-suites-matrix-test.sh)
SL='d["jobs"]["suite-list"]'; SU='d["jobs"]["suites"]'
LS="[s for s in $SL['steps'] if s.get('id') == 'list'][0]"
LEG="[s for s in $SU['steps'] if (s.get('env') or {}).get('SUITE')][0]"
GR="[s for s in $SU['steps'] if 'install-scanner.sh grype' in (s.get('run') or '')][0]"
case_fs suites-job-missing          bad "d['jobs'].pop('suites')"
case_fs suite-list-missing          bad "d['jobs'].pop('suite-list')"
case_fs suite-list-id-changed       bad "$LS['id'] = 'other'"
case_fs suite-list-output-gone      bad "$SL.pop('outputs')"
case_fs suite-list-output-other     bad "$SL['outputs']['suites'] = '\${{ steps.other.outputs.suites }}'"
case_fs suite-list-if               bad "$SL['if'] = 'false'"
case_fs suite-list-if-push          bad "$SL['if'] = \"github.event_name == 'push'\""
case_fs suite-list-env              bad "$SL['env'] = {'X': '1'}"
case_fs suite-list-step-if          bad "$LS['if'] = 'false'"
case_fs suite-list-checkout-creds   bad "$SL['steps'][0]['with'].pop('persist-credentials')"
case_fs suite-list-extra-step       bad "$SL['steps'].append({'run': 'true'})"
case_fs suites-needs-gone           bad "$SU.pop('needs')"
case_fs suites-needs-other          bad "$SU['needs'] = 'lint'"
case_fs suites-matrix-literal       bad "$SU['strategy']['matrix']['suite'] = ['check-archive-test.sh']"
case_fs suites-matrix-other-output  bad "$SU['strategy']['matrix']['suite'] = '\${{ fromJSON(needs.suite-list.outputs.other) }}'"
case_fs suites-matrix-include       bad "$SU['strategy']['matrix']['include'] = [{'suite': 'x'}]"
case_fs suites-matrix-exclude       bad "$SU['strategy']['matrix']['exclude'] = [{'suite': 'chain-verify-test.sh'}]"
case_fs suites-fail-fast            bad "$SU['strategy']['fail-fast'] = 'true'"
case_fs suites-max-parallel         bad "$SU['strategy']['max-parallel'] = '1'"
case_fs suites-strategy-gone        bad "$SU.pop('strategy')"
case_fs suites-job-if               bad "$SU['if'] = 'false'"
case_fs suites-job-if-push          bad "$SU['if'] = \"github.event_name == 'push'\""
case_fs suites-job-continue         bad "$SU['continue-on-error'] = 'true'"
case_fs suites-job-timeout          bad "$SU['timeout-minutes'] = '1'"
case_fs suites-job-permissions      bad "$SU['permissions'] = {'contents': 'write'}"
case_fs suites-job-env              bad "$SU['env'] = {'SUITE': 'x'}"
case_fs suites-job-container        bad "$SU['container'] = 'alpine'"
case_fs suites-job-runs-on          bad "$SU['runs-on'] = 'self-hosted'"
case_fs suites-job-renamed          bad "$SU['name'] = 'suites'"
case_fs suites-leg-if               bad "$LEG['if'] = 'false'"
case_fs suites-leg-continue         bad "$LEG['continue-on-error'] = 'true'"
case_fs suites-leg-suite-env-literal bad "$LEG['env']['SUITE'] = 'x'"
case_fs suites-leg-suite-env-gone   bad "$LEG.pop('env')"
case_fs suites-leg-shell            bad "$LEG['shell'] = \"bash -c 'true' {0}\""
case_fs suites-leg-removed          bad "$SU['steps'][:] = [s for s in $SU['steps'] if s is not $LEG]"
case_fs suites-grype-always         bad "$GR['if'] = 'true'"
case_fs suites-grype-condition-narrowed bad "$GR['if'] = \"\${{ matrix.suite == 'vex-scope-test.sh' }}\""
case_fs suites-grype-removed        bad "$SU['steps'][:] = [s for s in $SU['steps'] if s is not $GR]"
case_fs suites-checkout-shallow     bad "$SU['steps'][0]['with'] = {'fetch-depth': '1'}"
case_fs suites-checkout-other-ref   bad "$SU['steps'][0]['with']['ref'] = 'main'"
case_fs suites-step-added           bad "$SU['steps'].append({'name': 'x', 'run': 'true'})"
case_fs suites-steps-reordered      bad "st = $SU['steps']; st[0], st[1] = st[1], st[0]"
case_fs suites-pip-env              bad "[s for s in $SU['steps'] if s.get('name') == 'pin pip (hash-checked)'][0]['env'] = {'PIP_INDEX_URL': 'http://x'}"

# the gate of full-suite.yml: the check allowlist-chain (REQ-CI-001, REQ-CI-007-AC2): the name, needs the suites job and no other, always runs (no event condition: the file has no push run), no checkout and no action, fails unless the result is exactly success
GT='d["jobs"]["allowlist-chain"]'
case_fs gate-renamed          bad "$GT['name'] = 'allowlist-chain-gate'"
case_fs gate-needs-gone       bad "$GT.pop('needs')"
case_fs gate-needs-extra      bad "$GT['needs'] = ['suites', 'lint']"
case_fs gate-needs-other      bad "$GT['needs'] = ['lint']"
case_fs gate-needs-str        bad "$GT['needs'] = 'suites'"
case_fs gate-needs-suite-list bad "$GT['needs'] = ['suite-list']"
case_fs gate-no-always        bad "$GT.pop('if')"
case_fs gate-if-always-wrapped ok  "$GT['if'] = '\${{ always() }}'"
case_fs gate-if-push-only     bad "$GT['if'] = \"github.event_name == 'push'\""
case_fs gate-if-or-push       bad "$GT['if'] = \"always() || github.event_name == 'push'\""
case_fs gate-if-pull-request  bad "$GT['if'] = \"always() && github.event_name == 'pull_request'\""
case_fs gate-if-always-plain   ok  "$GT['if'] = 'always()'"
case_fs gate-if-push-added     bad "$GT['if'] = \"always() && github.event_name == 'push'\""
case_fs gate-if-push-added-wrapped bad "$GT['if'] = \"\${{ always() && github.event_name == 'push' }}\""
case_fs gate-if-false         bad "$GT['if'] = 'false'"
case_fs gate-success          bad "$GT['if'] = '\${{ success() }}'"
case_fs gate-checkout         bad "$GT['steps'].insert(0, $SU['steps'][0])"
case_fs gate-action           bad "$GT['steps'].insert(0, {'uses': 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1'})"
case_fs gate-or-true          bad "$GT['steps'][0]['run'] += ' || true'"
case_fs gate-skipped-ok       bad "$GT['steps'][0]['run'] = '[ \"\$RESULT\" != failure ] || exit 1'"
case_fs gate-empty-ok         bad "$GT['steps'][0]['run'] = '[ \"\$RESULT\" = success ] || [ -z \"\$RESULT\" ] || exit 1'"
case_fs gate-env-wrong        bad "$GT['steps'][0]['env']['RESULT'] = '\${{ needs.suite-list.result }}'"
case_fs gate-env-lit          bad "$GT['steps'][0]['env']['RESULT'] = 'success'"
case_fs gate-env-gone         bad "$GT['steps'][0].pop('env')"
case_fs gate-continue         bad "$GT['steps'][0]['continue-on-error'] = 'true'"
case_fs gate-step-if          bad "$GT['steps'][0]['if'] = 'false'"
case_fs gate-job-env          bad "$GT['env'] = {'X': '1'}"
case_fs gate-runs-on          bad "$GT['runs-on'] = 'self-hosted'"
case_fs gate-permissions      bad "$GT['permissions'] = {'checks': 'write'}"
case_fs gate-timeout          bad "$GT['timeout-minutes'] = '1'"
case_fs gate-container        bad "$GT['container'] = 'alpine'"
case_fs gate-continue-job     bad "$GT['continue-on-error'] = 'true'"
case_fs gate-step-added       bad "$GT['steps'].append({'run': 'true'})"
case_fs gate-missing          bad "d['jobs'].pop('allowlist-chain')"
case_fs gate-impersonated     bad "d['jobs']['replacement'] = {'name': 'allowlist-chain', 'runs-on': 'ubuntu-latest', 'steps': [{'run': 'true'}]}"
case_fs gate-impersonated-by-id bad "d['jobs']['allowlist-chain-2'] = {'name': 'x', 'runs-on': 'ubuntu-latest', 'steps': [{'run': 'true'}]}; d['jobs']['allowlist-chain']['needs'] = ['suites', 'allowlist-chain-2']"
# the old four-shard form of REQ-CI-001 is no longer accepted: a shard job and a gate that needs the shards
case_fs shard-form-refused    bad "d['jobs']['allowlist-chain-1'] = {'name': 'allowlist-chain-1', 'runs-on': 'ubuntu-latest', 'steps': [{'run': 'true'}]}; d['jobs']['allowlist-chain']['needs'] = ['allowlist-chain-1']"
case_ impersonate-allowlist bad "d['jobs']['replacement'] = {'name': 'allowlist', 'runs-on': 'ubuntu-latest', 'steps': [{'run': 'true'}]}"
case_ impersonate-by-id     bad "d['jobs']['allowlist-chain-x'] = {'name': 'allowlist', 'runs-on': 'ubuntu-latest', 'steps': [{'run': 'true'}]}"

# judge mode: PIN_WIRING_JUDGE_GIT=<commit> judges THAT
# commit's .github/workflows/ci.yml, read as a git object from the current repo (nothing checked out or run), and
# does nothing else; exit 1 and the reasons when it fails
gitcase() {  # gitcase <name> <expect ok|bad> <python edit or empty> [the workflow file the edit applies to, ci.yml by default]
  local r="$work/git-$1"; rm -rf "$r"; mkdir -p "$r/.github/workflows"
  cp "$here/.github/workflows/ci.yml" "$r/.github/workflows/ci.yml"
  cp "$here"/.github/workflows/*.y*ml "$r/.github/workflows/" 2>/dev/null || true
  if [ -n "$3" ]; then python3 - "$r/.github/workflows/${4:-ci.yml}" "$3" <<'PY'
import sys, yaml
p, edit = sys.argv[1], sys.argv[2]
d = yaml.load(open(p), Loader=yaml.BaseLoader)
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False)
PY
  fi
  ( cd "$r" && git init -q . && git add -A && git -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -qm c )
  if out=$(cd "$r" && PIN_WIRING_JUDGE_GIT="$(cd "$r" && git rev-parse HEAD)" bash "$here/.github/agent/tests/pin-wiring-test.sh" 2>&1); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS git:$1 → $got"
  else failn=$((failn+1)); echo "FAIL git:$1 → $got, want $2 ($out)"; fi
}
gitcase the-real-ci-at-a-commit   ok  ""
gitcase counting-step-wrapped-at-a-commit bad "w = $CW; w['run'] = 'bash bin/check-file-allowlist-test.sh || true'"
# the policy at the commit is read too: a missing entry is refused (and so is a missing file, above)

# the govulncheck-gate judge runs in judge mode too, over the head's own ci.yml (the trusted gate path)
GVJ="d['jobs']['build']['steps']"
GVI="[k for k, s in enumerate($GVJ) if 'check-govulncheck.py' in (s.get('run') or '')][0]"
gitcase govulncheck-gate-old-step-at-a-commit  bad "$GVJ[$GVI]['run'] = 'govulncheck ./...'"
gitcase govulncheck-gate-no-installer-at-a-commit  bad "$GVJ[:] = [s for s in $GVJ if s.get('run') != 'bash bin/install-scanner.sh go']"
gitcase govulncheck-gate-extra-step-at-a-commit  bad "$GVJ.insert($GVI, {'run': 'cp /bin/true /usr/local/bin/fscache-go/bin/govulncheck'})"
gitcase fetch-true-at-a-commit    bad "$fe['run'] = 'true'"
gitcase inserted-step-at-a-commit bad "$steps.insert(2, {'run': 'git update-ref refs/remotes/origin/main HEAD'})"
gitcase fetch-depth-at-a-commit   bad "$steps[0].pop('with')"
gitcase gate-or-true-at-a-commit  bad "$GT['steps'][0]['run'] += ' || true'" full-suite.yml
gitcase suites-leg-if-at-a-commit bad "$LEG['if'] = 'false'" full-suite.yml
gitcase full-suite-push-at-a-commit bad "d['on']['push'] = {'branches': ['main']}" full-suite.yml

case_ job-needs-skipped          bad "d['jobs']['skip_guard'] = {'runs-on': 'ubuntu-latest', 'if': 'false', 'steps': [{'run': 'true'}]}; d['jobs']['build']['needs'] = 'skip_guard'"
# a bump of an action that ci.yml uses moves the ref in every step that uses it; the ref is not judged here. The action name stays exact, in every job.
BUMP="for j in d['jobs'].values(): "
BUMP+="[s.__setitem__('uses', '%s') for s in (j.get('steps') or []) "
BUMP+="if s.get('uses', '').startswith('actions/setup-python@')]"
case_ uses-digest-bumped       ok  "${BUMP//%s/actions/setup-python@abababababababababababababababababababab}"
case_ uses-other-action-name   bad "${BUMP//%s/evil/setup-python@5fda3b95a4ea91299a34e894583c3862153e4b97}"
BUMPJ="[s.__setitem__('uses', '%s') for s in d['jobs']['JOB']['steps'] if s.get('uses', '').startswith('actions/%a@')]"
for jb in ci suite-list suites; do
  wf=ci.yml; cs=case_; case $jb in suite-list|suites) wf=full-suite.yml; cs=case_fs;; esac
  for act in checkout setup-go setup-python upload-artifact; do
    if python3 - "$here/.github/workflows/$wf" "$jb" "$act" <<'PYU'
import sys, yaml
d = yaml.load(open(sys.argv[1]), Loader=yaml.BaseLoader)
sys.exit(0 if any(s.get("uses", "").startswith("actions/" + sys.argv[3] + "@") for s in d["jobs"][sys.argv[2]]["steps"]) else 1)
PYU
    then
      b=${BUMPJ//JOB/$jb}; b=${b//%a/$act}
      $cs "uses-$act-in-$jb-digest-bumped" ok  "${b//%s/actions/$act@abababababababababababababababababababab}"
      $cs "uses-$act-in-$jb-other-owner"   bad "${b//%s/evil/$act@abababababababababababababababababababab}"
    fi
  done
done
# CodeQL's three actions live in the job ci only (their owner is github, not actions)
for act in init autobuild analyze; do
  b="[s.__setitem__('uses', '%s') for s in d['jobs']['build']['steps'] if s.get('uses', '').startswith('github/codeql-action/$act@')]"
  case_ "uses-codeql-$act-digest-bumped" ok  "${b//%s/github/codeql-action/$act@abababababababababababababababababababab}"
  case_ "uses-codeql-$act-other-owner"   bad "${b//%s/evil/codeql-action/$act@abababababababababababababababababababab}"
done
case_ uses-third-party-in-ci bad "d['jobs']['build']['steps'].insert(2, {'uses': 'actions/cache@abababababababababababababababababababab'})"
case_ uses-third-party-in-last-position bad "d['jobs']['build']['steps'].append({'uses': 'docker/login-action@abababababababababababababababababababab'})"
case_ uses-local-action-in-ci bad "d['jobs']['build']['steps'].insert(2, {'uses': './.github/actions/x'})"
case_ uses-third-party-in-other-job bad "${EXTRA}d['jobs']['extra']['steps'].append({'uses': 'actions/cache@abababababababababababababababababababab'})"
case_ ci-job-uses-download-artifact bad "d['jobs']['build']['steps'].append({'uses': 'actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333', 'with': {'name': 'x'}})"
case_ candidate-uses-cache-action bad "d['jobs']['candidate']['steps'].insert(1, {'uses': 'actions/cache@cf430e030ddbb5b0abf93d22962f4752f3646cd9'})"
case_ candidate-step-dropped bad "d['jobs']['candidate']['steps'].pop(3)"
case_ candidate-extra-env-token bad "d['jobs']['candidate']['env']['BASH_ENV'] = '/tmp/x'"
case_ candidate-id-token-back bad "d['jobs']['candidate']['permissions']['id-token'] = 'write'"
case_ candidate-aws-role-action bad "d['jobs']['candidate']['steps'].insert(9, {'uses': 'aws-actions/configure-aws-credentials@dc15517bef6b1d2dbba9c6871a971c61ecfbc08e', 'with': {'role-to-assume': 'x'}})"
case_ candidate-crane-install-back bad "d['jobs']['candidate']['steps'].insert(1, {'name': 'install crane (pinned by checksum)', 'run': 'bash bin/install-scanner.sh crane'})"
case_ ci-crane-install-back bad "d['jobs']['build']['steps'].insert(5, {'name': 'install crane (pinned by checksum)', 'run': 'bash bin/install-scanner.sh crane'})"
case_ candidate-osv-install-dropped bad "d['jobs']['candidate']['steps'] = [s for s in d['jobs']['candidate']['steps'] if s.get('run') != 'bash bin/install-scanner.sh osv-scanner']"
case_ candidate-tag-push-local-tag bad "[s.__setitem__('run', 'git push origin \"refs/tags/\$(bash .github/scripts/version.sh)\"') for s in d['jobs']['candidate']['steps'] if s.get('name') == \"create the candidate\\'s git tag\"]"
case_ candidate-tag-push-with-v bad "[s.__setitem__('run', 'git push origin \"HEAD:refs/tags/v\$(bash .github/scripts/version.sh)\"') for s in d['jobs']['candidate']['steps'] if s.get('name') == \"create the candidate\\'s git tag\"]"
case_ candidate-tag-made-by-git-push bad "[s.__setitem__('run', 'git push origin \"HEAD:refs/tags/\$(bash .github/scripts/version.sh)\"') for s in d['jobs']['candidate']['steps'] if s.get('name') == \"create the candidate\\'s git tag\"]"
case_ candidate-permission-widened bad "d['jobs']['candidate']['permissions']['issues'] = 'write'"
case_ second-job-named-candidate bad "d['jobs']['other'] = {'name': 'candidate', 'runs-on': 'ubuntu-24.04', 'steps': [{'run': 'true'}]}"
case_ uses-reusable-workflow-job bad "d['jobs']['extra'] = {'uses': 'o/r/.github/workflows/w.yml@abababababababababababababababababababab'}"
# each job's actions are judged on their own, so one job cannot borrow another's
case_ ci-uses-bumped-digest-ok ok "d['jobs']['build']['steps'][11]['uses'] = 'actions/setup-python@abababababababababababababababababababab'"
case_msg ci-uses-setup-python-other-owner "d['jobs']['build']['steps'][11]['uses'] = 'evil/setup-python@0123456789abcdef0123456789abcdef01234567'" "the ci step 12 (evil/setup-python@0123456789abcdef0123456789abcdef01234567) is not a judged action step"
case_msg ci-uses-extra-action-step "d['jobs']['build']['steps'].insert(3, {'name': 'x', 'uses': 'actions/cache@0123456789abcdef0123456789abcdef01234567'})" "the ci step 4 (x) is not a judged action step"
RUNX="d['jobs']['suites']['steps'][3]['run'] += ' || true'"
case_msg_fs run-changed-names-step "$RUNX" "the suites step 4 ("
case_msg_fs run-changed-names-key  "$RUNX" "differs in: run"
case_msg counting-step-key-names-the-step "w = $CW; w['if'] = 'false'" "has \`if\` (a counting step has no key but name and run)"
case_msg counted-twice-names-the-suite "d['jobs']['build']['steps'].append(dict($CW))" "the suite bin/check-file-allowlist-test.sh is counted by more than one step"
case_ impersonate-by-name     bad "d['jobs']['replacement'] = {'name': 'allowlist-chain', 'runs-on': 'ubuntu-latest', 'needs': 'allowlist-chain', 'if': '\${{ always() }}', 'steps': [{'run': 'true'}]}"
case_ job-name-expression     bad "${EXTRA}d['jobs']['extra']['name'] = '\${{ matrix.x }}'"
case_ job-name-expr-spaced    ok  "${EXTRA}d['jobs']['extra']['name'] = 'lint (\${{ matrix.x }})'"
case_ job-matrix-other        ok  "${EXTRA}d['jobs']['extra']['strategy'] = {'matrix': {'x': ['1']}}"
case_ checks-write-job        bad "${EXTRA}d['jobs']['extra']['permissions'] = {'checks': 'write'}"
case_ checks-write-all        bad "d['permissions'] = 'write-all'"
case_ checks-write-top        bad "d['permissions'] = {'contents': 'read', 'checks': 'write'}"
case_ name-expr-quoted        bad "${EXTRA}d['jobs']['extra']['name'] = \"\${{ 'allowlist-chain' || '}} ' }}\""
case_ name-expr-multiline     bad "${EXTRA}d['jobs']['extra']['name'] = \"\${{\\n  'allowlist-chain'\\n}}\""
case_ name-expr-function      bad "${EXTRA}d['jobs']['extra']['name'] = \"x \${{ format('{0}', 'a') }}\""
case_ job-needs-list             bad "d['jobs']['build']['needs'] = ['lint']"
case_ job-timeout                bad "d['jobs']['build']['timeout-minutes'] = '1'"
case_ job-concurrency            bad "d['jobs']['build']['concurrency'] = {'group': 'x', 'cancel-in-progress': 'true'}"
case_ job-concurrency-other-job  bad "${EXTRA}d['jobs']['extra']['concurrency'] = {'group': 'x', 'cancel-in-progress': 'true'}"
case_fs job-concurrency-suites     bad "d['jobs']['suites']['concurrency'] = {'group': 'x', 'cancel-in-progress': 'false'}"
case_ job-concurrency-same       bad "d['jobs']['build']['concurrency'] = d['concurrency'] if 'concurrency' in d else {'group': \"\${{ github.event_name == 'pull_request' && github.run_attempt == '1' && format('ci-pr-{0}', github.event.pull_request.number) || format('ci-{0}-{1}', github.run_id, github.run_attempt) }}\", 'cancel-in-progress': 'true'}"
case_ on-workflow-call           bad "d['on']['workflow_call'] = {}"
case_ on-workflow-dispatch       bad "d['on']['workflow_dispatch'] = {}"
case_ on-merge-group             bad "d['on']['merge_group'] = {'types': ['checks_requested']}"
case_ on-schedule                bad "d['on']['schedule'] = [{'cron': '0 0 * * *'}]"
case_ wf-concurrency             bad "d['concurrency'] = {'group': 'x', 'cancel-in-progress': 'true'}"
case_ wf-concurrency-reviewed ok "d['concurrency'] = {'group': \"ci-\${{ github.ref }}\", 'cancel-in-progress': \"\${{ github.ref_name != 'develop' && github.ref_name != 'main' && !startsWith(github.ref_name, 'release/') && !startsWith(github.ref_name, 'hotfix/') }}\"}"
case_ wf-concurrency-shared-ref bad "d['concurrency'] = {'group': \"\${{ github.workflow }}-\${{ github.ref }}\", 'cancel-in-progress': \"\${{ github.ref_name != 'develop' && github.ref_name != 'main' && !startsWith(github.ref_name, 'release/') && !startsWith(github.ref_name, 'hotfix/') }}\"}"
case_ job-permissions            bad "d['jobs']['build']['permissions'] = {'contents': 'write'}"
case_ job-regains-a-block        bad "d['jobs']['build']['permissions'] = {'contents': 'read'}"
case_ wf-permissions-gains-pr-read bad "d['permissions'] = {'contents': 'read', 'pull-requests': 'read'}"
case_ wf-permissions-gains-write bad "d['permissions'] = {'contents': 'read', 'pull-requests': 'write'}"
case_ wf-permissions-widened     bad "d['permissions'] = {'contents': 'write'}"
case_ wf-permissions-id-token    bad "d['permissions'] = {'contents': 'read', 'id-token': 'write'}"
case_ wf-permissions-removed     bad "d.pop('permissions')"
case_ wf-permissions-empty       bad "d['permissions'] = {}"
case_ runs-on-self-hosted        bad "d['jobs']['build']['runs-on'] = 'self-hosted'"
case_ runs-on-list               bad "d['jobs']['build']['runs-on'] = ['ubuntu-latest', 'x']"
case_ job-strategy-matrix        bad "d['jobs']['build']['strategy'] = {'fail-fast': 'true'}"
case_ expression-in-comment      bad "$fe['run'] = '# \${{ fromJSON(\\'\"\\\\nexit 0\\\\n#\"\\') }}\\n' + $fe['run']"
case_ expression-in-fetch        bad "$fe['run'] = '# \${{ github.sha }}\\n' + $fe['run']"
case_fs expression-in-leg-comment  bad "$LEG['run'] = '# \${{ github.sha }}\\n' + $LEG['run']"
case_ anchor-alias-in-ci         bad "sh = {'k': 'v'}; d['jobs']['build']['x-shared'] = sh; d['jobs']['build']['strategy']['x-shared'] = sh"
case_ anchor-bomb                bad "a = ['x']; b = [a, a, a, a, a, a, a, a, a]; c = [b, b, b, b, b, b, b, b, b]; e = [c, c, c, c, c, c, c, c, c]; d['jobs']['build']['bomb'] = [e, e, e, e, e, e, e, e, e]"

for u in 00a0 3000 2028 2029; do
  case_ "unicode-space-comment-$u" bad "$fe['run'] = '\\u$u# x\\n' + $fe['run']"
  case_fs "unicode-space-in-leg-$u" bad "$LEG['run'] = '\\u$u# x\\n' + $LEG['run']"
done
case_ cr-in-fetch            bad "$fe['run'] = $fe['run'] + '\\r'"
case_ vt-in-fetch            bad "$fe['run'] = '\\x0b# x\\n' + $fe['run']"
case_ ff-in-fetch            bad "$fe['run'] = '\\x0c# x\\n' + $fe['run']"
case_ ctrl-in-fetch          bad "$fe['run'] = $fe['run'] + '\\x01'"
case_ nbsp-inside-command    bad "$fe['run'] = $fe['run'].replace('bash bin', 'bash\\u00a0bin')"
case_ tab-comment-still-ok-shape bad "$fe['run'] = '\\t# note\\n' + $fe['run'] + ' || true'"

# duplicate keys can only be written as text, so these edit the YAML text of a copy
textcase() {  # textcase <name> <expect> <python expression editing the text variable t> [the workflow file, ci.yml by default; full-suite.yml is judged by fsjudge]
  local f="$work/t-$1.yml" jf=judge; cp "$here/.github/workflows/${4:-ci.yml}" "$f"; [ "${4:-ci.yml}" = ci.yml ] || jf=fsjudge
  python3 - "$f" "$3" <<'PY'
import sys
p, edit = sys.argv[1], sys.argv[2]
t = open(p).read()
exec(edit)
open(p, "w").write(t)
PY
  if out=$($jf "$f"); then got=ok; else got=bad; fi
  if [ "$got" = "$2" ]; then pass=$((pass+1)); echo "PASS $1 → $got ($out)"
  else failn=$((failn+1)); echo "FAIL $1 → $got, want $2 ($out)"; fi
}
textcase duplicate-run-in-counting-step bad "a = 'run: bash bin/check-file-allowlist-test.sh'; assert a in t; t = t.replace(a, a + '\\n        run: true', 1)"
textcase duplicate-name-ci-job         bad "t = t.replace('  ci:\\n    name: ci (\${{ matrix.chip }})', '  ci:\\n    name: ci (\${{ matrix.chip }})\\n    name: ci (\${{ matrix.chip }})', 1)"
textcase duplicate-name-gate-job       bad "t = t.replace('  allowlist-chain:\\n    name: allowlist-chain', '  allowlist-chain:\\n    name: allowlist-chain\\n    name: allowlist-chain', 1)" full-suite.yml
textcase duplicate-top-level-key       bad "t = t.replace('\\njobs:\\n', '\\npermissions:\\n  contents: read\\njobs:\\n', 1)"
textcase the-text-edit-itself-is-neutral ok "t = t"

# a job in ANOTHER workflow file that takes a protected check name, or can render as one, or a workflow that cannot be read
for mut in "name" "ci-name" "id" "expr" "garbage" "okexpr" "checks" "checks-top" "quoted" "noperms"; do
  rm -rf "$work/wf-$mut"; mkdir -p "$work/wf-$mut"; cp "$here"/.github/workflows/*.y*ml "$work/wf-$mut/"
  case "$mut" in
    name) printf 'name: x\non: push\npermissions:\n  contents: read\njobs:\n  zz:\n    name: allowlist-chain\n    runs-on: ubuntu-latest\n    steps:\n      - run: "true"\n' > "$work/wf-$mut/zz.yml" ;;
    ci-name) printf 'name: x\non: push\npermissions:\n  contents: read\njobs:\n  zz:\n    name: ci (amd64)\n    runs-on: ubuntu-latest\n    steps:\n      - run: "true"\n' > "$work/wf-$mut/zz.yml" ;;
    id) printf 'name: x\non: push\npermissions:\n  contents: read\njobs:\n  allowlist-chain:\n    runs-on: ubuntu-latest\n    steps:\n      - run: "true"\n' > "$work/wf-$mut/zz.yml" ;;
    expr) printf 'name: x\non: push\npermissions:\n  contents: read\njobs:\n  zz:\n    name: ${{ matrix.n }}\n    runs-on: ubuntu-latest\n    steps:\n      - run: "true"\n' > "$work/wf-$mut/zz.yml" ;;
    garbage) printf 'jobs: [\n' > "$work/wf-$mut/zz.yml" ;;
    checks) printf 'name: x\non: push\npermissions:\n  contents: read\njobs:\n  zz:\n    runs-on: ubuntu-latest\n    permissions:\n      checks: write\n    steps:\n      - run: "true"\n' > "$work/wf-$mut/zz.yml" ;;
    checks-top) printf 'name: x\non: push\npermissions: write-all\njobs:\n  zz:\n    runs-on: ubuntu-latest\n    steps:\n      - run: "true"\n' > "$work/wf-$mut/zz.yml" ;;
    noperms) printf 'name: x\non: push\njobs:\n  zz:\n    runs-on: ubuntu-latest\n    steps:\n      - run: "true"\n' > "$work/wf-$mut/zz.yml" ;;
    quoted) cat > "$work/wf-$mut/zz.yml" <<'WF'
name: x
on: push
permissions:
  contents: read
jobs:
  zz:
    name: "${{ 'allowlist-chain' || '}} ' }}"
    runs-on: ubuntu-latest
    steps:
      - run: "true"
WF
      ;;
    okexpr) printf 'name: x\non: push\npermissions:\n  contents: read\njobs:\n  zz:\n    name: scan (${{ matrix.n }})\n    runs-on: ubuntu-latest\n    steps:\n      - run: "true"\n' > "$work/wf-$mut/zz.yml" ;;
  esac
  want=bad; [ "$mut" = okexpr ] && want=ok
  if out=$(PIN_WIRING_WORKFLOWS_DIR="$work/wf-$mut" judge "$here/.github/workflows/ci.yml"); then got=ok; else got=bad; fi
  if [ "$got" = "$want" ]; then pass=$((pass+1)); echo "PASS other-workflow-$mut → $got"; else failn=$((failn+1)); echo "FAIL other-workflow-$mut → $got, want $want ($out)"; fi
done

# the judge does not read required-checks.json (only the release decide job does): an unreadable file at PIN_WIRING_POLICY_FILE, or one that lists the gate, changes nothing
printf '{not json' > "$work/pol-required-garbage.json"
if out=$(PIN_WIRING_POLICY_FILE="$work/pol-required-garbage.json" judge "$here/.github/workflows/ci.yml"); then pass=$((pass+1)); echo "PASS required-checks.json is not read"; else failn=$((failn+1)); echo "FAIL required-checks.json is read ($out)"; fi

gvgate_ci="${PIN_WIRING_WORKFLOWS_DIR:-$here/.github/workflows}/ci.yml"
if gvgate_judge "$gvgate_ci"; then pass=$((pass+1)); echo "PASS govulncheck-gate real job"; else failn=$((failn+1)); echo "FAIL govulncheck-gate real job is not the Check-equivalent form"; fi
gvgate_mut() { # gvgate_mut LABEL OLD NEW : the ci.yml with one change inside the job ci must be refused (OLD occurs in the file)
  python3 - "$gvgate_ci" "$work/gvgate-ci.yml" "$2" "$3" <<'PY'
import sys
t = open(sys.argv[1]).read(); a, b = sys.argv[3], sys.argv[4]
assert a in t, a
open(sys.argv[2], "w").write(t.replace(a, b, 1))
PY
  if gvgate_judge "$work/gvgate-ci.yml"; then failn=$((failn+1)); echo "FAIL govulncheck-gate $1 accepted"; else pass=$((pass+1)); echo "PASS govulncheck-gate $1 → refused"; fi
}
gvgate_mut "old-bare-step" 'python3 -I -B bin/check-govulncheck.py --scanners .github/policy/scanners.json --out "$RUNNER_TEMP/gv"' 'govulncheck ./...'
# the anchor includes the amd64 condition: the build block (v0.4 part 2) has its own, earlier `bash bin/install-scanner.sh go`, and the gate's is the one after it
gvgate_mut "no-installer" "if: matrix.chip == 'amd64'
        run: bash bin/install-scanner.sh go" "if: matrix.chip == 'amd64'
        run: true"
gvgate_mut "script-path" 'bin/check-govulncheck.py' 'bin/check-other.py'
gvgate_mut "scanner-list" '.github/policy/scanners.json' '/tmp/scanners.json'
gvgate_mut "no-isolation-flags" 'python3 -I -B bin' 'python3 bin'
gvgate_mut "id-token" 'security-events: write' 'security-events: write
      id-token: write'
gvgate_mut "job-renamed" 'name: build (${{ matrix.chip }})' 'name: build'
gvgate_mut "installer-chip-condition-dropped" $'      - name: install govulncheck\n        if: matrix.chip == \'amd64\'\n' $'      - name: install govulncheck\n'
gvgate_mut "install-and-copy" 'bash bin/install-scanner.sh govulncheck' 'bash bin/install-scanner.sh govulncheck && cp /bin/true ~/go/bin/govulncheck'
gvgate_mut "planted-binary-step" '      - name: govulncheck (the same judgment as Check)' '      - name: plant
        run: cp /bin/true /usr/local/bin/fscache-go/bin/govulncheck
      - name: govulncheck (the same judgment as Check)'

echo "pin-wiring: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
