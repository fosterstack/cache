#!/usr/bin/env bash
# Covers: v0.4 CI parts 1 and 2, pieces C1-C10 and D1-D6, and the fix round R3-R7 — ci.yml is one job `build` per chip that runs on every push with new commits, keeps every check of the old test, lint, govulncheck,
# analyze (go), fips140-only and allowlist jobs as steps, builds the chip's apks and hands them on; one job `candidate` (needs build) that assembles, scans with Grype and OSV-Scanner and pushes the candidate; and one job `ci`
# per chip (needs build and candidate, runs even when they fail) whose check names `ci (amd64)` and `ci (arm64)` carry the scan's verdict (R4); scan.yml is gone, and the required-checks list names `ci (amd64)`,
# `ci (arm64)` and `candidate`; codeql.yml and the pull-request-only jobs are gone; .github/scripts/build.sh is the one build code. R3: a push to develop, main, release/* or hotfix/* never loses its run (group per run,
# never cancelled), any other push shares one group per ref and cancels the older run. R5: no Amazon Inspector and no id-token in CI; the candidate's OSV-Scanner step is RUN against a stand-in scanner.
# R6: the candidate's git tag is created for the run's own commit without sending any object (a `git push` of the tag is refused by GitHub when develop's tip changed a file under .github/workflows, because the job
# token has no `workflows` permission). The candidate's last step (still after both scanners and both image copies, still excluded on dependabot branches, still named refs/tags/<output of .github/scripts/version.sh>,
# no leading v, the full -g<hash> kept) creates the ref through the REST API: `gh api` with POST to repos/$GITHUB_REPOSITORY/git/refs, ref refs/tags/<version>, sha $GITHUB_SHA (the run's commit, never HEAD of a moved
# branch), with GH_TOKEN set to the job's `${{ github.token }}`. If the create works the step passes. If the ref already exists ("Reference already exists") the step reads it back: at $GITHUB_SHA it passes, at another
# commit it fails. If the create is refused for any other reason, the step reads the branch's tip (`gh api repos/$GITHUB_REPOSITORY/git/ref/heads/$GITHUB_REF_NAME`, .object.sha): when the tip is no longer $GITHUB_SHA
# the run's commit has been superseded (Promote looks the tag up only on develop's head), so the step prints a notice naming the tag, the commit and the refusal, and passes; when the tip is still $GITHUB_SHA, or cannot
# be read, the step fails. So the create is not claimed to succeed when the branch has moved on: GitHub may refuse it, and the step is correct whichever way GitHub rules. No step of the candidate job runs `git push`.
# The candidate's permissions stay exactly contents: write and packages: write (no `workflows`, no other). The step is RUN against a stand-in `gh`. R7: the `ci` verdict job's strategy has fail-fast: false, so one
# chip's failure shows both chips.
# REQ-REL-004-AC11 (check d7): the candidate's one step that runs bin/check-fips.sh unchanged on the run's own images (--images out, --digests from out/production.digest and out/fips.digest, --out) sits right after both scanners
# and right before the push, with no `if`, no `continue-on-error`, no new action, download or install and no token, so its failure fails candidate, ci (amd64) and ci (arm64) and nothing is pushed.
# Rules (English first): see the acceptance criteria C1-C10 (part 1) and D1-D6 (part 2) of the change. The workflow is read by parsing the YAML (and its text, for pins and the removed jobs); nothing is run.
# Every check is also run against a well-formed stand-in workflow broken in one named way, since a check that cannot fail proves nothing. Needs bash and python3 with PyYAML.
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
export CIW_ROOT="$root"   # the OSV-Scanner step is run against the real bin/check-osv-vex.py
work=$(mktemp -d -t ci-workflow.XXXXXX)
trap '[ -d "$work" ] && rm -rf -- "$work"' EXIT
pass=0; failn=0
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
python3 -c 'import yaml' 2> /dev/null || { echo "FAIL python3 needs PyYAML (install the python3-yaml package)"; echo "ci-workflow: 0 passed, 1 failed"; exit 1; }

cat > "$work/ciw.py" <<'PY'
import json, os, re, shlex, shutil, subprocess, sys, tempfile, yaml

CODEQL = "915412ff23e8b7659517e607487dbeae018f2934"   # the commit codeql.yml used before it was deleted (C5)
ACTIONS = {  # C7: no new action is added (part 2, D3: download-artifact, the pin scan.yml used; R5: configure-aws-credentials is gone, Inspector is for release)
    "actions/checkout": "# v7.0.1", "actions/setup-go": "# v7.1.0", "actions/setup-python": "# v7.1.0", "actions/upload-artifact": "# v7.0.2",
    "actions/download-artifact": "# v8.0.2",
    "github/codeql-action/init": "# v4.39.5", "github/codeql-action/autobuild": "# v4.39.5", "github/codeql-action/analyze": "# v4.39.5"}
AMD = "matrix.chip == 'amd64'"
NOTMAIN = "github.ref_name != 'main'"
SHA = {"actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/setup-go": "d8cbb8045d7f43706b9177cceb36c1f91a6644d5",
       "actions/setup-python": "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0", "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
       "actions/download-artifact": "9000827ccba6bdab643e8b6fd33ac0654aef8333"}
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
    (R, ["-r .github/agent/test-requirements.txt", "python3 .github/agent/bin/tests/test_pin_plain_forms.py"], False, None, None),
    (U, "actions/upload-artifact", False, None, {"name": "coverage-profiles-${{ matrix.chip }}"}),
    (R, ["GOFIPS140=v", "go build -o /tmp/fscache-fips ./cmd/fscache"], False, None, None),   # the module version is left out: a new certificate moves it (bin/refresh-inputs.sh), not this suite
    (R, ["GOFIPS140=v", "GODEBUG=fips140=only go test -race -shuffle=on ./..."], False, None, None),
    (R, ["bash bin/check-file-allowlist-test.sh"], True, None, None),
    (R, ["bash .github/agent/tests/govulncheck-fixtures-test.sh"], True, None, None),
    (R, ["bash bin/suite-guard.sh files"], True, None, None),
    (R, ["python3 bin/check-workflow-permissions.py"], True, None, None),
    (R, ["bash .github/agent/tests/docs-snippets-test.sh"], True, None, None),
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
REMOVED_CONTEXTS = ["test", "lint", "govulncheck", "analyze (go)", "allowlist", "fips140-only", "requirements", "go-exact-pins", "reproducibility", "scan"]   # D4: the last two went with scan.yml
# the stand-in's own expressions (R3): the real file is judged by evaluating its group and cancel-in-progress for each kind of ref, never by this text
PROT = "github.ref_name == 'develop' || github.ref_name == 'main' || startsWith(github.ref_name, 'release/') || startsWith(github.ref_name, 'hotfix/')"
GROUP = "ci-${{ (%s) && github.run_id || github.ref }}" % PROT
CANCEL = "!(%s)" % PROT
IF = "join(github.event.commits.*.id, '') != ''"
CIF = IF + " && github.ref_name != 'main'"   # the candidate's condition: ci's, and main never builds (version.sh refuses main)

CIJ = "always() && " + IF   # the verdict job runs even when build or candidate failed, or was skipped: then its check is red, not missing
VERDICT_GOOD = r"""[ "$BUILD" = success ] || { echo "build: $BUILD" >&2; exit 1; }
if [ "$BRANCH" = main ]; then want=skipped; else want=success; fi
[ "$CANDIDATE" = "$want" ] || { echo "candidate: $CANDIDATE, want $want" >&2; exit 1; }
"""
NOCHIP = "matrix.chip"
NEXT_AFTER_VERSION_TEST = 29   # the stand-in numbers its steps; the build block follows step 28, the version suite
DEP = "!startsWith(github.ref_name, 'dependabot/')"
ARCHIVE_PULL = "bash bin/archive-pull.sh --pointer build/archive.json --out archive"
def runs_tool(run, script, tool): return re.search(r"bin/%s\s+%s(\s|$)" % (re.escape(script), re.escape(tool)), run) is not None

def fail(m): print(m); sys.exit(1)
# R4: (needs.build.result, needs.candidate.result, branch, the check is green). On main the candidate never runs, so skipped is its good answer; anywhere else skipped, failure and cancelled are red.
VERDICTS = [("success", "success", "feature/x", True), ("success", "success", "develop", True), ("success", "success", "dependabot/x", True), ("success", "success", "release/v0.4", True), ("success", "success", "hotfix/x", True),
            ("success", "skipped", "main", True),
            ("success", "skipped", "feature/x", False), ("success", "skipped", "develop", False), ("success", "failure", "feature/x", False), ("success", "cancelled", "feature/x", False),
            ("failure", "success", "feature/x", False), ("cancelled", "success", "feature/x", False), ("skipped", "success", "feature/x", False), ("failure", "skipped", "feature/x", False),
            ("failure", "skipped", "main", False), ("cancelled", "skipped", "main", False), ("skipped", "skipped", "main", False), ("success", "failure", "main", False), ("success", "cancelled", "main", False)]
# R5: the OSV-Scanner step of the candidate. The stand-in script is the smallest honest one; each broken form of it (OSV_BROKEN) must be refused by osv_behaviour.
# Rule: each image tar and the Go modules are scanned before the verdict; an exit other than 0 or 1, or zero packages, is a scan that did not run; any finding (at exit 0 too) or an exit 1 is judged by
# bin/check-osv-vex.py against the published VEX (with the tar's variant and platform), and the step fails unless it exits 0.
OSV_GOOD = r"""set +e -uo pipefail
rc=0
o() {
  local variant=$1 platform=$2 kind=$3 c n f flags=(); shift 3
  [ "$kind" != image ] || flags=(--archive)
  osv-scanner scan "$kind" "${flags[@]}" --format json "$@" > /tmp/osv.json; c=$?
  n=$(jq '[.results[]?.packages[]?] | length' /tmp/osv.json 2>/dev/null) || n=0
  f=$(jq '[.results[]?.packages[]?.vulnerabilities[]?] | length' /tmp/osv.json 2>/dev/null) || f=0
  if [ "$c" -ne 0 ] && [ "$c" -ne 1 ]; then rc=1; return; fi
  if [ "${n:-0}" -eq 0 ]; then rc=1; return; fi
  if [ "$c" -eq 1 ] || [ "${f:-0}" -gt 0 ]; then
    python3 bin/check-osv-vex.py --vex .vex/fosterstack-cache.openvex.json --report /tmp/osv.json ${variant:+--variant "$variant"} ${platform:+--platform "$platform"} || rc=1
  fi
}
while read -r ref; do
  tag="${ref##*:}"; v="${tag#cand-}"
  o "${v%-*}" "linux/${tag##*-}" image "/tmp/arc/${tag}.tar"
done < /tmp/refs.txt
o "" "" source go.mod
o "" "" source tools/requirements/go.mod
exit "$rc"
"""
OSV_BROKEN = {   # name -> (the text in OSV_GOOD, what replaces it)
    "osv-exit-ignored": ('  if [ "$c" -ne 0 ] && [ "$c" -ne 1 ]; then rc=1; return; fi\n', ""),
    "osv-stops-at-first-finding": ('|| rc=1\n  fi\n', '|| exit 1\n  fi\n'),
    "osv-exit-0-findings-unjudged": ('if [ "$c" -eq 1 ] || [ "${f:-0}" -gt 0 ]; then', 'if [ "$c" -eq 1 ]; then'),
    "osv-exit-1-unjudged": ('if [ "$c" -eq 1 ] || [ "${f:-0}" -gt 0 ]; then', 'if [ "${f:-0}" -gt 0 ]; then'),
    "osv-vex-not-applied": ('python3 bin/check-osv-vex.py --vex .vex/fosterstack-cache.openvex.json --report /tmp/osv.json ${variant:+--variant "$variant"} ${platform:+--platform "$platform"} || rc=1', 'rc=1'),
    "osv-vex-verdict-ignored": ('|| rc=1\n  fi\n', '|| true\n  fi\n'),
    "osv-no-variant": ('${variant:+--variant "$variant"} ', ""),
    "osv-no-platform": (' ${platform:+--platform "$platform"}', ""),
    "osv-zero-packages-pass": ('  if [ "${n:-0}" -eq 0 ]; then rc=1; return; fi\n', ""),
    "osv-no-go-modules": ('o "" "" source tools/requirements/go.mod\n', ""),
    "osv-no-root-module": ('o "" "" source go.mod\n', ""),
    "osv-final-verdict-dropped": ('exit "$rc"\n', "exit 0\n"),
}
# the VEX the step is run against: busybox@1.37.0 CVE-2025-60876 excepted on every image; libfips@1.0 CVE-2025-11111 excepted on the fips arm64 child alone
_VEX_OCI = "pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache"
def _vex_st(cve, product, sub):
    return {"vulnerability": {"@id": "https://nvd.nist.gov/vuln/detail/" + cve, "name": cve}, "timestamp": "2026-09-20T09:00:00-04:00",
            "products": [{"@id": product, "subcomponents": [{"@id": sub}]}], "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
            "impact_statement": "test"}
OSV_VEX = {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://fosterstack.com/vex/cache/openvex", "author": "FosterStack LLC", "role": "vendor",
           "timestamp": "2026-09-20T09:00:00-04:00", "version": 1,
           "statements": [_vex_st("CVE-2025-60876", _VEX_OCI, "pkg:generic/busybox@1.37.0"),
                          _vex_st("CVE-2025-11111", _VEX_OCI + "&variant=fips&arch=arm64", "pkg:generic/libfips@1.0")]}
def _osv_pkgs(*vulns):
    return json.dumps([{"package": {"name": n, "version": v, "ecosystem": "Debian:12"}, "vulnerabilities": [{"id": i}]} for n, v, i in vulns])
OSV_COVERED = ("busybox", "1.37.0", "CVE-2025-60876")
OSV_UNCOVERED = ("libssl3", "3.0.0", "CVE-2025-99999")
OSV_SCOPED = ("libfips", "1.0", "CVE-2025-11111")
def osv_behaviour(step, cand):
    """R5: RUN the step against a stand-in osv-scanner and the real bin/check-osv-vex.py with a VEX of two statements: every image tar and both go.mod files are scanned before the verdict; a finding the
    VEX excepts passes (at exit 1 and at exit 0); an uncovered finding fails at exit 1 and at exit 0; a finding scoped to one variant and chip passes on that tar alone; an exit 1 with no finding in the
    report, any exit other than 0 and 1, a scanner that is not there and a scan of zero packages each fail the step. The stand-in prints an osv-scanner JSON report (results[].packages[])."""
    run = run_of(step)
    base = tempfile.mkdtemp(prefix="ciw-osv.")
    try:
        tmp = base + "/t"; repo = base + "/repo"; bindir = base + "/bin"
        os.makedirs(tmp + "/arc"); os.makedirs(repo + "/tools/requirements"); os.makedirs(repo + "/.vex"); os.makedirs(bindir); os.makedirs(base + "/rt")
        os.symlink(os.path.join(os.environ["CIW_ROOT"], "bin"), repo + "/bin")   # the real bin/check-osv-vex.py and the matcher it loads
        json.dump(OSV_VEX, open(repo + "/.vex/fosterstack-cache.openvex.json", "w"))
        refs = []
        for v in ("production", "fips"):
            for a in ("amd64", "arm64"):
                tag = "cand-%s-%s" % (v, a); refs.append("ghcr.io/fosterstack/cache:" + tag)
                open("%s/arc/%s.tar" % (tmp, tag), "w").close(); open("%s/arc/%s.id" % (tmp, tag), "w").write("sha256:x\n")
        open(tmp + "/refs.txt", "w").write("\n".join(refs) + "\n")
        open(repo + "/go.mod", "w").write("module x\n"); open(repo + "/tools/requirements/go.mod", "w").write("module y\n")
        open(base + "/summary", "w").close()
        stub = bindir + "/osv-scanner"
        open(stub, "w").write("""#!/bin/bash
echo "$*" >> "$OSV_LOG"
a="$*"
pkgs='[{"package": {"name": "zlib", "version": "1.3", "ecosystem": "Debian:12"}}]'
rc=0
hit=0
if [ "${OSV_MATCH:-}" = "@rootmod" ]; then [[ "$a" == *source* && "$a" == *go.mod* && "$a" != *requirements* ]] && hit=1
elif [ -n "${OSV_MATCH:-}" ] && [[ "$a" == *"$OSV_MATCH"* ]]; then hit=1; fi
if [ "$hit" = 1 ]; then
  rc=${OSV_RC:-0}
  if [ "${OSV_REPORT:-}" = zero ]; then echo '{"results": []}'; exit "$rc"; fi
  [ -z "${OSV_REPORT:-}" ] || pkgs="$OSV_REPORT"
fi
if [ -n "${OSV_EMPTYMOD:-}" ] && [[ "$a" == *go.mod* ]]; then   # one result per go.mod named: the chosen module's inventory is empty, the others' are not
  out=""
  for p in "$@"; do case "$p" in *go.mod) k=$pkgs; [ "$p" != "$OSV_EMPTYMOD" ] || k='[]'; out="$out${out:+, }"'{"source": {"path": "'$p'"}, "packages": '$k'}';; esac; done
  echo "{\\"results\\": [$out]}"; exit 0
fi
echo "{\\"results\\": [{\\"source\\": {\\"path\\": \\"x\\"}, \\"packages\\": $pkgs}]}"
exit "$rc"
""")
        os.chmod(stub, 0o755)
        text = run.replace("/tmp/", tmp + "/")
        def go(extra, path=None):
            log = base + "/log"; open(log, "w").close()
            env = {"PATH": path or (bindir + ":" + os.environ.get("PATH", "/usr/bin:/bin")), "HOME": base, "OSV_LOG": log, "GITHUB_STEP_SUMMARY": base + "/summary", "RUNNER_TEMP": base + "/rt",
                   "GITHUB_ACTIONS": "true", "GITHUB_REF_NAME": "feature/x", "GITHUB_WORKSPACE": repo, "PYTHONDONTWRITEBYTECODE": "1"}
            env.update({k: str(v) for k, v in (cand.get("env") or {}).items() if "${{" not in str(v)})
            env.update({k: str(v) for k, v in (step.get("env") or {}).items() if "${{" not in str(v)})
            env.update(extra)
            r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", text], cwd=repo, env=env, capture_output=True, text=True, timeout=120)
            return r.returncode, [l for l in open(log).read().splitlines() if l.strip()], r.stdout[-200:] + r.stderr[-200:]
        rc, log, out = go({})
        if rc != 0: fail("the OSV-Scanner step fails on a clean scan (exit %d): %s" % (rc, out.strip()[:160]))
        for ref in refs:
            tag = ref.rsplit(":", 1)[1]
            if not any("image" in l and "--archive" in l and tag + ".tar" in l for l in log): fail("the OSV-Scanner step did not run `scan image --archive` on the tar of %s" % tag)
        if not any("source" in l and "tools/requirements/go.mod" in l for l in log): fail("the OSV-Scanner step did not scan tools/requirements/go.mod")
        if not any("source" in l and re.search(r"(?<!requirements/)go\.mod", l) for l in log): fail("the OSV-Scanner step did not scan the root go.mod")
        clean = sorted(set(log))
        U, C, S = _osv_pkgs(OSV_UNCOVERED), _osv_pkgs(OSV_COVERED), _osv_pkgs(OSV_SCOPED)
        scans = [("an uncovered finding (exit 1) in the root go.mod (alone in its command)", {"OSV_MATCH": "@rootmod", "OSV_RC": "1", "OSV_REPORT": U}, False)] \
            if any("source" in l and "go.mod" in l and "requirements" not in l for l in log) else []
        for what, extra, ok_ in scans + [
                ("an uncovered finding (exit 1) in the first image tar", {"OSV_MATCH": "cand-production-amd64.tar", "OSV_RC": "1", "OSV_REPORT": U}, False),
                ("an uncovered finding listed at exit 0 in the last image tar", {"OSV_MATCH": "cand-fips-arm64.tar", "OSV_RC": "0", "OSV_REPORT": U}, False),
                ("an uncovered finding (exit 1) in tools/requirements/go.mod", {"OSV_MATCH": "tools/requirements/go.mod", "OSV_RC": "1", "OSV_REPORT": U}, False),
                ("an uncovered finding listed at exit 0 in tools/requirements/go.mod", {"OSV_MATCH": "tools/requirements/go.mod", "OSV_RC": "0", "OSV_REPORT": U}, False),
                ("a covered and an uncovered finding (exit 1) in one image tar", {"OSV_MATCH": "cand-fips-amd64.tar", "OSV_RC": "1", "OSV_REPORT": _osv_pkgs(OSV_COVERED, OSV_UNCOVERED)}, False),
                ("a finding the VEX excepts (exit 1) in an image tar", {"OSV_MATCH": "cand-production-arm64.tar", "OSV_RC": "1", "OSV_REPORT": C}, True),
                ("a finding the VEX excepts listed at exit 0 in an image tar", {"OSV_MATCH": "cand-fips-amd64.tar", "OSV_RC": "0", "OSV_REPORT": C}, True),
                ("a finding the VEX excepts (exit 1) in tools/requirements/go.mod", {"OSV_MATCH": "tools/requirements/go.mod", "OSV_RC": "1", "OSV_REPORT": C}, True),
                ("a finding the VEX excepts for fips on arm64 alone, in the fips arm64 tar", {"OSV_MATCH": "cand-fips-arm64.tar", "OSV_RC": "1", "OSV_REPORT": S}, True),
                ("the fips-arm64-only finding in the fips amd64 tar (the platform must be passed)", {"OSV_MATCH": "cand-fips-amd64.tar", "OSV_RC": "1", "OSV_REPORT": S}, False),
                ("the fips-arm64-only finding in the production arm64 tar (the variant must be passed)", {"OSV_MATCH": "cand-production-arm64.tar", "OSV_RC": "1", "OSV_REPORT": S}, False),
                ("exit 1 with no finding in the report", {"OSV_MATCH": "cand-production-amd64.tar", "OSV_RC": "1"}, False),
                ("exit 2 (a scanner error) on an image, its report listing packages", {"OSV_MATCH": "cand-fips-amd64.tar", "OSV_RC": "2"}, False),
                ("exit 127 on an image", {"OSV_MATCH": "cand-production-arm64.tar", "OSV_RC": "127"}, False),
                ("exit 128 (no packages found) on a go module", {"OSV_MATCH": "tools/requirements/go.mod", "OSV_RC": "128", "OSV_REPORT": "zero"}, False),
                ("a scan of zero packages in an image (exit 0)", {"OSV_MATCH": "cand-fips-amd64.tar", "OSV_REPORT": "zero"}, False),
                ("a scan of zero packages in a go module (exit 0)", {"OSV_MATCH": "tools/requirements/go.mod", "OSV_REPORT": "zero"}, False),
                ("an empty inventory for the root go.mod while tools/requirements/go.mod has packages (each module is counted on its own)", {"OSV_EMPTYMOD": "go.mod"}, False),
                ("an empty inventory for tools/requirements/go.mod while the root go.mod has packages (each module is counted on its own)", {"OSV_EMPTYMOD": "tools/requirements/go.mod"}, False)]:
            rc, log, out = go(extra)
            if ok_ and rc != 0: fail("the OSV-Scanner step fails with %s: a finding the published VEX excepts passes (exit %d): %s" % (what, rc, out.strip()[:160]))
            if not ok_ and rc == 0: fail("the OSV-Scanner step passes with %s: an uncovered finding, a scanner error or an empty scan is never a clean pass" % what)
            if sorted(set(log)) != clean: fail("with %s the OSV-Scanner step stopped early: it must scan every target before the verdict (scanned %d of %d)" % (what, len(set(log)), len(clean)))
        if not shutil.which("osv-scanner", path="/usr/bin:/bin"):
            rc, log, out = go({}, path="/usr/bin:/bin")
            if rc == 0: fail("the OSV-Scanner step passes when osv-scanner is not installed")
    finally: shutil.rmtree(base, ignore_errors=True)
TAG_SHA = "1234567890abcdef1234567890abcdef12345678"   # the run's commit (GITHUB_SHA); the scratch repository's HEAD is another commit, as on a branch that moved on
TAG_VER = "0.4.0-gabcdef012345"
def tag_behaviour(step, cand):
    """R6: RUN the tag step against a stand-in `gh` (it logs its arguments and answers by method and path; a field flag means POST, as in gh) in a scratch git repository whose HEAD is not $GITHUB_SHA: a POST
    that works passes (one POST to repos/<repo>/git/refs naming refs/tags/<version> and the run's sha); "Reference already exists" (422) passes when the ref reads back at $GITHUB_SHA and fails when it reads
    back at another commit; any other refusal reads the branch tip (GET repos/<repo>/git/ref/heads/<branch>): a tip that is no longer $GITHUB_SHA passes with a notice naming the tag, the commit and the
    refusal; a tip still at $GITHUB_SHA, or one that cannot be read, fails. Without GH_TOKEN the stand-in refuses, as gh does in Actions."""
    run = run_of(step)
    base = tempfile.mkdtemp(prefix="ciw-tag.")
    try:
        repo = base + "/repo"; bindir = base + "/bin"
        os.makedirs(repo + "/.github/scripts"); os.makedirs(bindir)
        open(repo + "/.github/scripts/version.sh", "w").write("#!/usr/bin/env bash\necho %s\n" % TAG_VER)
        subprocess.run(["git", "init", "-q", repo], check=True)
        subprocess.run(["git", "-c", "user.email=a@b.test", "-c", "user.name=ci", "commit", "-q", "--allow-empty", "-m", "x"], cwd=repo, check=True)
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()
        stub = bindir + "/gh"
        open(stub, "w").write("""#!/bin/bash
[ -n "${GH_TOKEN:-}" ] || { echo "gh: To use GitHub CLI in a GitHub Actions workflow, set the GH_TOKEN environment variable." >&2; exit 4; }
method=""; path=""; post=0; jq=""
while [ $# -gt 0 ]; do
  case "$1" in
    api) ;;
    -X|--method) method=$2; shift ;;
    --method=*) method=${1#--method=} ;;
    -f|-F|--field|--raw-field) post=1; shift ;;
    -f*|-F*) post=1 ;;
    --jq|-q) jq=$2; shift ;;
    --jq=*) jq=${1#--jq=} ;;
    -H|--header|--input|--hostname) shift ;;
    repos/*) path=$1 ;;
  esac
  shift
done
[ -n "$method" ] || { [ "$post" = 1 ] && method=POST || method=GET; }
echo "$method $path | $ARGS_ALL" >> "$GH_LOG"
if [ "$method" = POST ]; then
  case "$GH_MODE" in
    ok) echo '{"ref": "refs/tags/x"}'; exit 0 ;;
    same|other) echo '{"message": "Reference already exists", "status": "422"}'; echo "gh: Reference already exists (HTTP 422)" >&2; exit 1 ;;
    *) echo '{"message": "Resource not accessible by integration", "status": "403"}'; echo "gh: Resource not accessible by integration (HTTP 403)" >&2; exit 1 ;;
  esac
fi
case "$path" in
  */git/ref/heads/*) case "$GH_MODE" in moved) sha=0000000000000000000000000000000000000002 ;; same|other|refused) sha=$GITHUB_SHA ;; *) echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;; esac ;;
  *) case "$GH_MODE" in same) sha=$GITHUB_SHA ;; other) sha=0000000000000000000000000000000000000001 ;; *) echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;; esac ;;
esac
obj='{"ref": "refs/tags/'$GH_VER'", "object": {"sha": "'$sha'", "type": "commit"}}'
case "$path" in *matching-refs*) obj="[$obj]" ;; esac
if [ -n "$jq" ]; then echo "$obj" | jq -r "$jq"; else echo "$obj"; fi
""")
        os.chmod(stub, 0o755)
        # the stand-in logs the whole command line; a wrapper keeps the arguments (bash cannot see its own "$@" after the loop)
        os.rename(stub, bindir + "/gh-real")
        open(stub, "w").write('#!/bin/bash\nARGS_ALL="$*" exec %s/gh-real "$@"\n' % bindir); os.chmod(stub, 0o755)
        def go(mode, token=True):
            log = base + "/log"; open(log, "w").close()
            env = {"PATH": bindir + ":" + os.environ.get("PATH", "/usr/bin:/bin"), "HOME": base, "GH_LOG": log, "GH_MODE": mode, "GH_VER": TAG_VER, "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "fosterstack/cache",
                   "GITHUB_SHA": TAG_SHA, "GITHUB_REF_NAME": "feature/x", "GITHUB_WORKSPACE": repo}
            for k, v in list((cand.get("env") or {}).items()) + list((step.get("env") or {}).items()):
                env[k] = "test-token" if str(v).strip() == "${{ github.token }}" else str(v)
            r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", run], cwd=repo, env=env, capture_output=True, text=True, timeout=60)
            return r.returncode, [l for l in open(log).read().splitlines() if l.strip()], (r.stdout + r.stderr)[-600:]
        rc, log, out = go("ok")
        if rc != 0: fail("the tag step fails when the POST works (exit %d): %s" % (rc, out.strip()[:160]))
        posts = [l for l in log if l.startswith("POST ")]
        if len(posts) != 1: fail("the tag step sent %d POST requests, want one: %s" % (len(posts), log))
        if posts[0].split(" ")[1] != "repos/fosterstack/cache/git/refs": fail("the tag POST went to %r, want repos/fosterstack/cache/git/refs" % posts[0].split(" ")[1])
        if not re.search(r"refs/tags/%s(?![\w.-])" % re.escape(TAG_VER), posts[0]) or "refs/tags/v" in posts[0]: fail("the tag POST does not name refs/tags/%s (no leading v): %s" % (TAG_VER, posts[0]))
        if TAG_SHA not in posts[0]: fail("the tag POST does not send the run's sha $GITHUB_SHA: %s" % posts[0])
        if head in posts[0]: fail("the tag POST sends HEAD of the checkout, not the run's commit: %s" % posts[0])
        rc, log, out = go("same")
        if rc != 0: fail("the tag step fails when the ref already exists at the run's commit (exit %d): %s" % (rc, out.strip()[:160]))
        rc, log, out = go("other")
        if rc == 0: fail("the tag step passes when the ref already exists at another commit")
        rc, log, out = go("refused")   # refused (403) and the branch tip is still the run's commit
        if rc == 0: fail("the tag step passes when the POST is refused for another reason (403) and the branch tip is still $GITHUB_SHA")
        rc, log, out = go("unreadable")   # refused (403) and the tip cannot be read
        if rc == 0: fail("the tag step passes when the POST is refused (403) and the branch tip cannot be read")
        rc, log, out = go("moved")   # refused (403) and the branch moved past the run's commit: superseded, the step passes with a notice
        if rc != 0: fail("the tag step fails when the POST is refused (403) and the branch tip is no longer $GITHUB_SHA (exit %d): %s" % (rc, out.strip()[:160]))
        if not any(l.startswith("GET repos/fosterstack/cache/git/ref/heads/feature/x ") for l in log): fail("the tag step did not read the tip of the branch (repos/<repo>/git/ref/heads/$GITHUB_REF_NAME): %s" % log)
        if "::notice::" not in out or TAG_VER not in out or TAG_SHA not in out or "not accessible" not in out: fail("the tag step's notice does not name the tag, the commit and the refusal: %s" % out.strip())
    finally: shutil.rmtree(base, ignore_errors=True)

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
def job_of(d):   # the per-chip job that holds the steps (R4: it was called ci, and ci is now the job that carries the verdict)
    j = d.get("jobs") or {}
    if "build" not in j: fail("no job with the id build")
    return j["build"]
def ci_of(d):
    j = d.get("jobs") or {}
    if "ci" not in j: fail("no job with the id ci")
    return j["ci"]

def cand_of(d):
    j = d.get("jobs") or {}
    if "candidate" not in j: fail("no job with the id candidate")
    return j["candidate"]
def find(steps, pred, what):
    for i, s in enumerate(steps):
        if pred(s): return i
    fail("no step " + what)
def run_of(s): return str(s.get("run", ""))
def uses_of(s): return str(s.get("uses", ""))
def step_run(*needles, tool=None):
    """a predicate for a run step: every needle is a substring of its run (tool = (script, name): the installer call, whole word)"""
    return lambda s: bool(run_of(s)) and all(n in run_of(s) for n in needles) and (tool is None or runs_tool(run_of(s), *tool))
def both(pred): return lambda s: pred(s) and NOCHIP not in str(s.get("if", ""))   # a step both chips run
def step_uses(action, **w):
    return lambda s: uses_of(s).startswith(action + "@") and all((s.get("with") or {}).get(k) == v for k, v in w.items())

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

REFS = [("develop", True), ("main", True), ("release/v0.4", True), ("hotfix/x", True), ("feature/x", False), ("bugfix/x", False), ("dependabot/x", False)]
def gh_eval(expr, ctx):
    """The tiny evaluator of R3: GitHub's expression subset the concurrency block needs: github.ref, github.ref_name, github.run_id, string literals, startsWith, && || ! == != and parentheses (&& and || give the operand, as GitHub's do)."""
    py, pos, expr = [], 0, expr.strip()
    tok = re.compile(r"\s*('[^']*'|[A-Za-z_][\w.]*|&&|\|\||!=|==|!|\(|\)|,)")
    while pos < len(expr):
        m = tok.match(expr, pos)
        if not m: raise ValueError("the evaluator does not understand: %s" % expr)
        w, pos = m.group(1), m.end()
        if w == "&&": py.append(" and ")
        elif w == "||": py.append(" or ")
        elif w == "!": py.append(" not ")
        elif w in ("!=", "==", "(", ")", ","): py.append(w)
        elif w.startswith("'"): py.append(repr(w[1:-1]))
        elif w.startswith("github."):
            k = w[len("github."):]
            if k not in ctx: raise ValueError("the evaluator does not know %s" % w)
            py.append(repr(ctx[k]))
        elif w == "startsWith": py.append("startsWith")
        else: raise ValueError("the evaluator does not know %s" % w)
    return eval("".join(py), {"__builtins__": {}}, {"startsWith": lambda a, b: str(a).lower().startswith(str(b).lower())})
def render(s, ctx): return re.sub(r"\$\{\{(.*?)\}\}", lambda m: str(gh_eval(m.group(1), ctx)), str(s))
def gh_bool(v, ctx):
    if isinstance(v, bool): return v
    r = str(gh_eval(unwrap(v), ctx)) if "${{" in str(v) else str(v)
    if r.lower() in ("true", "false"): return r.lower() == "true"
    raise ValueError("cancel-in-progress is %r, not a boolean" % r)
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
        if on_of(d) != {"push": {"branches": ["**", "!release-merge-tmp/**"]}}:
            fail("on is %r, want only push of branches ['**', '!release-merge-tmp/**']" % on_of(d))
    elif name == "c2":  # D1 and R4: exactly three jobs: build (the old per-chip ci), candidate, and ci (the verdict, judged by r4)
        if sorted(d["jobs"]) != ["build", "candidate", "ci"]: fail("jobs are %s, want build, candidate and ci" % list(d["jobs"]))
        j = job_of(d)
        if j.get("name") != "build (${{ matrix.chip }})": fail("job name is %r" % j.get("name"))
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
        c = cand_of(d)
        if c.get("name") != "candidate": fail("the candidate job's name is %r, want exactly candidate" % c.get("name"))
        if c.get("needs") not in ("build", ["build"]): fail("candidate needs %r, want build" % c.get("needs"))
        if c.get("runs-on") != "ubuntu-24.04": fail("candidate runs-on is %r, want ubuntu-24.04" % c.get("runs-on"))
        if "strategy" in c: fail("the candidate job has a strategy: it is one job for both chips")
        if "if" not in c or unwrap(c["if"]) != CIF: fail("candidate if is %r, want %r (build's condition, and main never builds)" % (c.get("if"), CIF))
    elif name == "c3":
        j = job_of(d)
        if "if" not in j: fail("the job has no if")
        if unwrap(j["if"]) != IF: fail("if is %r, want %r" % (j["if"], IF))
        for label, p, want in PAYLOADS:
            try: got = ev(j["if"], p)
            except ValueError as e: fail(str(e))
            if got != want: fail("%s: the job would %s, want %s" % (label, "run" if got else "be skipped", "run" if want else "be skipped"))
        if unwrap(cand_of(d).get("if", "")) != CIF: fail("the candidate job's if is %r, want %r" % (cand_of(d).get("if"), CIF))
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
        first, last = min(chipped), max(chipped)
        if any(i not in chipped for i in range(first, last + 1)): fail("the amd64-only steps are not one block: a step between the first and the last is not amd64-only")
        for (kind, needle, exact, cond, w), p in zip(STEPS, pos):
            for k, v in (w or {}).items():
                got = (steps[p].get("with") or {}).get(k)
                if got != v: fail("%s: with.%s is %r, want %r" % (needle if kind == U else needle[0], k, got, v))
        cps = steps[pos[STEPS.index(next(s for s in STEPS if s[1] == "actions/upload-artifact"))]]
        paths = str(cps["with"].get("path", ""))
        for want in ("/tmp/root.out", "/tmp/req.out"):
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
        if sorted(d["jobs"]) != ["build", "candidate", "ci"]: fail("jobs are %s" % list(d["jobs"]))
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
    elif name == "c8":  # part 1: the coverage artifact is per chip; part 2 (D2) adds the apk artifact, per chip too
        ups = [s for s in job_of(d)["steps"] if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
        if sorted(str(u["with"].get("name")) for u in ups) != ["apk-${{ matrix.chip }}", "coverage-profiles-${{ matrix.chip }}"]:
            fail("the build job's artifacts are %s, want coverage-profiles-${{ matrix.chip }} and apk-${{ matrix.chip }}" % [u["with"].get("name") for u in ups])
        if text.count("upload-artifact@") != 2: fail("not exactly two upload-artifact steps in the workflow")
    elif name == "c9":  # R3: the group and the cancel expression are EVALUATED for each kind of ref (the way ev() does for the condition), not compared with a text
        c = d.get("concurrency") or {}
        group, cancel = c.get("group"), c.get("cancel-in-progress")
        if not group or cancel is None: fail("the workflow has no concurrency group or cancel-in-progress: %r" % c)
        for jid, j in d["jobs"].items():
            if "concurrency" in j: fail("the job %s has its own concurrency" % jid)
        def at(ref, run_id):
            ctx = {"ref": "refs/heads/" + ref, "ref_name": ref, "run_id": str(run_id), "event_name": "push"}
            return render(group, ctx), gh_bool(cancel, ctx)
        for ref, protected in REFS:
            g1, c1 = at(ref, 1001); g2, c2_ = at(ref, 1002)
            if protected:
                if c1 or c2_: fail("a push to %s would cancel the older run (cancel-in-progress is %r): its run would be lost" % (ref, c1))
                if g1 == g2: fail("two pushes to %s share the group %r: the newer would queue behind or replace the older run, which is lost" % (ref, g1))
            else:
                if not (c1 and c2_): fail("a push to %s does not cancel the older run of its ref" % ref)
                if g1 != g2: fail("two pushes to %s get the groups %r and %r: the older run is never cancelled" % (ref, g1, g2))
        if at("feature/x", 1)[0] == at("feature/y", 1)[0]: fail("two feature branches share one group: one cancels the other's run")
        if at("feature/x", 1)[0] == at("bugfix/x", 1)[0]: fail("a feature and a bugfix branch share one group")
    elif name == "c10":
        p = base + "/.github/policy/required-checks.json"
        if not os.path.exists(p): fail("no required-checks.json")
        rc = json.load(open(p))["required_checks"]
        ctx = [r["context"] for r in rc]
        if len(ctx) != len(set(ctx)): fail("a context is listed twice")
        for c in ("ci (amd64)", "ci (arm64)", "candidate"):
            if c not in ctx: fail("missing context " + c)
        for c in REMOVED_CONTEXTS:
            if c in ctx: fail("the old context %r is still listed" % c)
        if sorted(ctx) != sorted(["ci (amd64)", "ci (arm64)", "candidate"]): fail("contexts are %s" % ctx)
        for r in rc:
            if r.get("integration_id") != 15368: fail("%s: integration_id %r" % (r["context"], r.get("integration_id")))
            if r.get("scope") != "push": fail("%s: scope %r" % (r["context"], r.get("scope")))
    elif name == "r4":  # R4: the job ci carries the scan's verdict, so both required checks go red when the build or the candidate does
        j = ci_of(d)
        if j.get("name") != "ci (${{ matrix.chip }})": fail("job ci's name is %r" % j.get("name"))
        need = j.get("needs"); need = [need] if isinstance(need, str) else need
        if sorted(need or []) != ["build", "candidate"]: fail("job ci needs %r, want build and candidate" % j.get("needs"))
        cond = unwrap(j.get("if", ""))
        if cond not in ("always() && " + IF, IF + " && always()"): fail("job ci's if is %r, want always() combined with %r (without always() a red build leaves the check unreported, not red)" % (j.get("if"), IF))
        if j.get("runs-on") != "ubuntu-24.04": fail("job ci runs-on %r, want ubuntu-24.04" % j.get("runs-on"))
        m = (j.get("strategy") or {}).get("matrix") or {}
        chips = set(m.get("chip") or []) | {i.get("chip") for i in m.get("include") or []}
        if chips != {"amd64", "arm64"}: fail("job ci's matrix chips are %r, want amd64 and arm64" % sorted(chips, key=str))
        if (j.get("strategy") or {}).get("fail-fast") is not False: fail("job ci's strategy.fail-fast is %r, want false: one chip's failure must show on both chips" % (j.get("strategy") or {}).get("fail-fast"))
        if j.get("permissions") not in (None, {"contents": "read"}): fail("job ci's permissions are %r: no token beyond contents read" % j.get("permissions"))
        for k in ("uses", "environment", "concurrency", "services", "container"):
            if k in j: fail("job ci has %s" % k)
        steps = j.get("steps") or []
        if len(steps) != 1: fail("job ci has %d steps, want one (and no checkout)" % len(steps))
        s = steps[0]
        if "uses" in s or not run_of(s).strip(): fail("job ci's one step is not a run step")
        if "${{" in run_of(s): fail("job ci's script has an interpolated expression: the results reach it through env variables only")
        if "secrets." in yaml.safe_dump(j) or "github.token" in yaml.safe_dump(j): fail("job ci reads a token")
        # the verdict is RUN, for each (build, candidate, branch): the env of the step is filled the way Actions fills it
        for build, cand, ref, want in VERDICTS:
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent", "GITHUB_REF_NAME": ref, "GITHUB_REF": "refs/heads/" + ref, "GITHUB_ACTIONS": "true"}
            for k, v in dict(j.get("env") or {}, **(s.get("env") or {})).items():
                mm = re.fullmatch(r"\$\{\{\s*needs\.(\w+)\.result\s*\}\}", str(v).strip())
                if mm and mm.group(1) in ("build", "candidate"): env[k] = build if mm.group(1) == "build" else cand
                elif str(v).strip() in ("${{ github.ref_name }}", "${{ github.ref }}"): env[k] = ref if "ref_name" in str(v) else "refs/heads/" + ref
                elif "${{" in str(v): fail("job ci's env %s is %r: only needs.build.result, needs.candidate.result and github.ref(_name) are read" % (k, v))
                else: env[k] = str(v)
            r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", run_of(s)], env=env, capture_output=True, text=True, timeout=30)
            if (r.returncode == 0) != want:
                fail("job ci with build %s, candidate %s on %s exits %d: %s" % (build, cand, ref, r.returncode, "its check would be green" if r.returncode == 0 else "its check would be red when it must be green"))
    elif name == "d2":  # the ci job builds the chip's apks and hands them on, with the code of .github/scripts/build.sh; no Witness
        steps = job_of(d)["steps"]
        if "witness" in text.lower(): fail("ci.yml names witness")
        vt = find(steps, lambda s: run_of(s).strip() == "bash bin/version-script-test.sh", "of the version suite (the test steps)")
        pull = find(steps, lambda s: run_of(s).strip() == ARCHIVE_PULL, "running exactly `%s`" % ARCHIVE_PULL)
        go = find(steps, both(step_run(tool=("install-scanner.sh", "go"))), "installing go with bin/install-scanner.sh on both chips (the lint step's amd64-only install does not count)")
        installs = ("crane", "aws-cli")
        if any(step_run(tool=("install-scanner.sh", t))(s) for t in installs for s in steps):
            fail("the build job installs crane or the aws CLI: it uses the runner's own tools (skopeo, aws)")
        mel = find(steps, both(step_run(tool=("install-build-tools.sh", "melange"))), "installing melange with bin/install-build-tools.sh")
        bw = find(steps, lambda s: run_of(s).strip().startswith("python3 -I bin/install-host-bwrap.py"), "running python3 -I bin/install-host-bwrap.py")
        build = find(steps, lambda s: run_of(s).strip() == "bash .github/scripts/build.sh apk", "running exactly `bash .github/scripts/build.sh apk`")
        up = find(steps, step_uses("actions/upload-artifact", name="apk-${{ matrix.chip }}", path="out"), "uploading the artifact apk-${{ matrix.chip }} from path out")
        for label, i in (("archive pull", pull), ("go", go), ("melange", mel), ("host bwrap", bw), ("build.sh apk", build), ("apk upload", up)):
            if i < vt: fail("the %s step is before the test steps" % label)
            if NOCHIP in str(steps[i].get("if", "")): fail("the %s step has a chip condition: both chips build" % label)
        if not (max(go, mel) < build and pull < bw < build and pull < build): fail("the tools and the archive are not ready before build.sh apk")
        if not build < up: fail("the apk upload is not after build.sh apk")
        # the build block sits after the test steps (the version suite and the two suites of D5) and before the amd64-only block: lint, govulncheck and CodeQL leave files behind, and the build refuses a modified tree
        chipped = [i for i, s in enumerate(steps) if NOCHIP in str(s.get("if", ""))]
        if not chipped: fail("no amd64-only steps to place the build block before")
        if max(up, go, mel, pull, bw, build) > min(chipped): fail("the build block is not before the amd64-only steps (lint, govulncheck, CodeQL leave files behind; the build refuses a modified tree)")
        blk = min(go, mel, pull, bw, build)
        for cmd in ("bash .github/agent/tests/ci-workflow-test.sh", "bash bin/rescan-statement-test.sh"):
            k = find(steps, lambda s, cmd=cmd: run_of(s).strip() == cmd, "running exactly `%s`" % cmd)
            if not k < blk: fail("the step of `%s` is not before the build block" % cmd)
    elif name == "d5":  # part 1's two gaps: nobody ran these two
        steps = job_of(d)["steps"]
        for cmd in ("bash .github/agent/tests/ci-workflow-test.sh", "bash bin/rescan-statement-test.sh"):
            hit = [s for s in steps if run_of(s).strip() == cmd]
            if len(hit) != 1: fail("%d steps run exactly `%s`, want one" % (len(hit), cmd))
            if "if" in hit[0]: fail("the step of `%s` has a condition: both chips run it" % cmd)
    elif name == "d3":
        c = cand_of(d)
        if c.get("permissions") != {"contents": "write", "packages": "write"}: fail("candidate permissions are %r, want contents: write and packages: write alone (R5: no id-token)" % c.get("permissions"))
        steps = c.get("steps") or []
        if not steps or not uses_of(steps[0]).startswith("actions/checkout@"): fail("the candidate's first step is not checkout")
        ctext = yaml.safe_dump(c)
        for w in ("witness",):
            if w in ctext.lower(): fail("the candidate job names " + w)
        for w in ("id-token", "inspector", "configure-aws-credentials", "aws-region", "aws inspector"):   # R5: the CI scan is Grype and OSV-Scanner; Amazon Inspector is for release
            if w in ctext.lower(): fail("the candidate job still has %r: Amazon Inspector and its cloud role are not in CI" % w)
        for w in ("crane push", "crane copy", "crane cp", "crane tag", "docker/", "docker login"):
            if w in ctext: fail("the candidate job has %r: the push is skopeo's, and no docker login action" % w)
        apko = find(steps, step_run(tool=("install-build-tools.sh", "apko")), "installing apko with bin/install-build-tools.sh")
        installs = ("crane", "aws-cli")
        if any(step_run(tool=("install-scanner.sh", t))(s) for t in installs for s in steps):
            fail("the candidate job installs crane or the aws CLI: the push is the runner's skopeo")
        pull = find(steps, lambda s: run_of(s).strip() == ARCHIVE_PULL, "running exactly `%s`" % ARCHIVE_PULL)
        dla = find(steps, step_uses("actions/download-artifact", name="apk-amd64", path="apk"), "downloading apk-amd64 into path apk")
        dlr = find(steps, step_uses("actions/download-artifact", name="apk-arm64", path="apk"), "downloading apk-arm64 into path apk")
        build = find(steps, lambda s: run_of(s).strip() == "bash .github/scripts/build.sh image", "running exactly `bash .github/scripts/build.sh image`")
        gi = find(steps, step_run(tool=("install-scanner.sh", "grype")), "installing grype with bin/install-scanner.sh")
        oi = find(steps, step_run(tool=("install-scanner.sh", "osv-scanner")), "installing osv-scanner with bin/install-scanner.sh (checksum-pinned)")
        lay = find(steps, step_run("bin/layout-archive.sh"), "making the image tars with bin/layout-archive.sh")
        gs = find(steps, step_run("bin/grype-scan.sh", "dist/"), "running bin/grype-scan.sh on the tars and the dist archives")
        osv = find(steps, step_run("osv-scanner scan", "--archive", "tools/requirements/go.mod"), "running osv-scanner scan (image, with --archive) over the image tars and (source) over go.mod and tools/requirements/go.mod")
        if not max(apko, pull, dla, dlr) < build: fail("a tool, the archive or an apk download comes after build.sh image")
        if not (build < lay < gs and build < gi < gs): fail("the scan is not after the image build and the grype install")
        if not (lay < osv and oi < osv and build < oi): fail("the OSV-Scanner step is not after the tars and the osv-scanner install")
        osv_behaviour(steps[osv], c)
        env = dict(c.get("env") or {})
        def resolved(s):
            e = dict(env); e.update(s.get("env") or {})
            r = run_of(s)
            for k, v in e.items(): r = r.replace("${%s}" % k, str(v)).replace("$" + k, str(v))
            return r
        pushes = [i for i, s in enumerate(steps) if "skopeo" in run_of(s)]
        copies = [i for i in pushes if "skopeo copy --all" in run_of(steps[i])]
        copytext = " ".join(resolved(steps[i]) for i in copies)
        if copytext.count("skopeo copy --all") < 2: fail("fewer than two `skopeo copy --all` (production and fips)")
        if "docker://ghcr.io/fosterstack/cache-candidates:" not in copytext: fail("no copy to docker://ghcr.io/fosterstack/cache-candidates:<version>")
        if not re.search(r"cache-candidates:[^ ]*-fips", copytext): fail("no copy to cache-candidates:<version>-fips")
        if not [i for i in pushes if "skopeo login" in run_of(steps[i])]: fail("no skopeo login")
        # R2 and R6: the git tag is made through the REST API for the run's own commit (no object is sent, so a branch that moved on cannot refuse it); registry tags and git tag keep version.sh's full x.y.z-g<hash>
        for i, s_ in enumerate(steps):
            if "git push" in run_of(s_): fail("candidate step %d runs `git push`: the job token has no `workflows` permission, so GitHub refuses a push when the branch moved on; the tag is made with `gh api`" % (i + 1))
        tagp = [i for i in range(len(steps)) if "gh api" in run_of(steps[i]) and re.search(r"repos/\$\{?GITHUB_REPOSITORY\}?/git/refs", run_of(steps[i]))]
        if len(tagp) != 1: fail("%d steps run `gh api` against repos/$GITHUB_REPOSITORY/git/refs, want one (the tag, no leading v: only the owner's release tags start with v)" % len(tagp))
        ts = steps[tagp[0]]; tr = run_of(ts)
        if not (re.search(r"-X\s+POST|--method[ =]POST", tr) or re.search(r"\s(-f|-F|--field|--raw-field)[ =]", tr)): fail("the tag step does not POST (no -X POST and no -f field)")
        vv = re.findall(r"(\w+)=\$\(bash \.github/scripts/version\.sh\)", tr)
        if not (re.search(r"refs/tags/\$\(bash \.github/scripts/version\.sh\)", tr) or any(re.search(r"refs/tags/\$\{?%s\}?(?![\w.-])" % v_, tr) for v_ in vv)): fail("the tag step does not name refs/tags/<output of .github/scripts/version.sh> (no leading v, nothing else)")
        if not re.search(r"sha[=:]\"?\$\{?GITHUB_SHA\b", tr): fail("the tag step does not send sha=$GITHUB_SHA (the run's own commit)")
        if re.search(r"rev-parse|\bHEAD\b|git (log|show|describe)", tr): fail("the tag step reads HEAD or git: the sha is $GITHUB_SHA alone, a moved branch must not change it")
        if str(ts.get("env", {}).get("GH_TOKEN", env.get("GH_TOKEN", ""))).strip() != "${{ github.token }}": fail("the tag step's GH_TOKEN is not `${{ github.token }}` (step env, or the job's)")
        if "scripts/version.sh" not in "".join(run_of(steps[i]) for i in copies + tagp): fail("the push steps do not read the version from .github/scripts/version.sh")
        for i in copies + tagp:
            if re.search(r"%%|-g[*.\[]", run_of(steps[i])): fail("push step %d strips the -g<hash> from the version: the registry tags and the git tag keep the full form" % (i + 1))
        pushes += tagp
        for i in pushes:
            if DEP not in str(steps[i].get("if", "")): fail("push step %d (%s) has no condition excluding %s" % (i + 1, run_of(steps[i]).strip().splitlines()[0][:40], DEP))
            if i < max(gs, osv): fail("a push step comes before a scan step")
        if tagp[0] < max(copies): fail("the tag step comes before an image copy: it is the candidate's last step")
        tag_behaviour(ts, c)
        if not any("skopeo login" in run_of(steps[i]) and i < min(copies) or "skopeo login" in run_of(steps[min(copies)]) for i in pushes): fail("the skopeo login is not before the copy")
    elif name == "d7":  # REQ-REL-004-AC11: the candidate's step that runs bin/check-fips.sh on the run's own images
        c = cand_of(d); steps = c.get("steps") or []
        hit = [i for i, s_ in enumerate(steps) if "check-fips.sh" in run_of(s_) or "check-fips" in uses_of(s_)]
        if len(hit) != 1: fail("%d candidate steps run bin/check-fips.sh, want exactly one" % len(hit))
        e = hit[0]; es = steps[e]; er = run_of(es)
        if any("check-fips.sh" in run_of(s_) for s_ in job_of(d).get("steps") or []): fail("the build job runs bin/check-fips.sh: it belongs to the candidate")
        if er.count("check-fips.sh") != 1: fail("the step names check-fips.sh %d times, want one command" % er.count("check-fips.sh"))
        cmds = [l for l in er.replace("\\\n", " ").splitlines() if re.match(r"\s*(bash\s+|\./)bin/check-fips\.sh(\s|$)", l)]
        if len(cmds) != 1: fail("no line that runs `bash bin/check-fips.sh` (or ./bin/check-fips.sh) as its own command")
        tail = cmds[0].split("check-fips.sh", 1)[1]
        if re.search(r"[|;&<>]", tail): fail("the check-fips.sh command is piped, chained or redirected: %s" % cmds[0].strip())
        if re.search(r"set \+e|\|\|\s*(true|:)|exit 0", er): fail("the step swallows the failure of bin/check-fips.sh")
        try: tok = shlex.split(cmds[0])
        except ValueError: tok = []
        def arg(flag):
            return tok[tok.index(flag) + 1] if flag in tok and tok.index(flag) + 1 < len(tok) else None
        if arg("--images") != "out": fail("the step passes --images %r, want out" % arg("--images"))
        if not arg("--digests") or arg("--digests").startswith("--"): fail("the step passes no --digests <file>")
        if not arg("--out") or arg("--out").startswith("--"): fail("the step passes no --out <dir>")
        for w in ("production.digest", "fips.digest", "image-production", "image-fips"):
            if w not in er: fail("the step does not make the digest list from out/production.digest and out/fips.digest (no %s)" % w)
        for k in ("if", "continue-on-error", "uses"):
            if k in es: fail("the check-fips step has %s" % k)
        if "${{" in er: fail("the check-fips script has an interpolated expression: it needs no token and no expression")
        if "github.token" in yaml.safe_dump(es) or "secrets." in yaml.safe_dump(es): fail("the check-fips step reads a token: it needs none")
        if re.search(r"\b(curl|wget|apt|apt-get|pip3?|npm|brew)\b|go install|gh release|install-scanner|install-build-tools|crane pull|docker pull", er): fail("the check-fips step downloads or installs something: it uses the tools on the runner")
        gs = find(steps, step_run("bin/grype-scan.sh", "dist/"), "running bin/grype-scan.sh")
        osv = find(steps, step_run("osv-scanner scan", "--archive", "tools/requirements/go.mod"), "running osv-scanner scan")
        pushes = [i for i, s_ in enumerate(steps) if "skopeo" in run_of(s_) or re.search(r"repos/\$\{?GITHUB_REPOSITORY\}?/git/refs", run_of(s_))]
        if not pushes: fail("no push step in the candidate")
        if e < max(gs, osv): fail("the check-fips step is before a scanner (Grype step %d, OSV step %d, it is step %d)" % (gs + 1, osv + 1, e + 1))
        if e > min(pushes): fail("the check-fips step is after a push step (step %d)" % (min(pushes) + 1))
        if e != max(gs, osv) + 1: fail("a step sits between the last scanner and the check-fips step: nothing is added for it, no action, download or install")
        if e + 1 != min(pushes): fail("the check-fips step is not right before the push (step %d)" % (min(pushes) + 1))
    elif name == "d4":
        wf = base + "/.github/workflows"
        if os.path.exists(wf + "/scan.yml"): fail(".github/workflows/scan.yml still exists")
        for f in sorted(os.listdir(wf)):
            if re.search(r"(?<![\w-])scan\.ya?ml", open(wf + "/" + f).read()): fail("%s names scan.yml" % f)
        rp = wf + "/release.yml"
        if not os.path.exists(rp): fail("no release.yml")
        tags = ((on_of(yaml.safe_load(open(rp))) or {}).get("push") or {}).get("tags") or []
        if tags != ["v*.*.*"]: fail("release.yml on.push.tags is %r, want exactly ['v*.*.*'] (a candidate tag has no v, so nothing excludes it)" % tags)
    elif name == "d6":
        sd = base + "/.github/scripts"; b = sd + "/build.sh"
        if not os.path.exists(b): fail("no .github/scripts/build.sh")
        if not os.access(b, os.X_OK): fail("build.sh is not executable")
        src = open(b).read(); lines = src.splitlines()
        if not lines or lines[0] != "#!/usr/bin/env bash": fail("the first line is %r" % (lines[:1],))
        if "set -euo pipefail" not in [l.strip() for l in lines]: fail("no line `set -euo pipefail`")
        if "witness" in src.lower(): fail("build.sh mentions witness")
        if "scripts/version.sh" not in src: fail("build.sh does not read the version from .github/scripts/version.sh")
        if re.search(r"(?<![A-Z_.])VERSION(?![A-Z_=])", src) or "git describe" in src: fail("build.sh reads a version from somewhere but version.sh (VERSION or git describe)")
        if "usage" not in src.lower(): fail("no usage line")
        scratch = tempfile.mkdtemp(prefix="ciw-build.")
        try:
            os.makedirs(scratch + "/.github/scripts")
            for f in ("build.sh", "version.sh"):
                if os.path.exists(sd + "/" + f): shutil.copy2(sd + "/" + f, scratch + "/.github/scripts/" + f)
            subprocess.run(["git", "init", "-q", scratch], check=True)
            def run(args, actions):
                env = {k: v for k, v in os.environ.items() if k != "GITHUB_ACTIONS"}
                if actions: env["GITHUB_ACTIONS"] = "true"
                r = subprocess.run(["bash", ".github/scripts/build.sh"] + args, cwd=scratch, env=env, capture_output=True, text=True, timeout=60)
                return r.returncode, r.stdout + r.stderr
            for args, actions, want in (([], True, "usage"), (["apk", "image"], True, "usage"), (["apk"], False, "outside GitHub Actions"), (["image"], False, "outside GitHub Actions")):
                rc, out = run(args, actions)
                if rc != 2: fail("build.sh %s (GITHUB_ACTIONS %s) exits %d, want 2" % (" ".join(args), "set" if actions else "unset", rc))
                if want not in out: fail("build.sh %s (GITHUB_ACTIONS %s) did not say %r: %s" % (" ".join(args), "set" if actions else "unset", want, out.strip()[:100]))
            rc, out = run(["nonsense"], False)
            if rc != 2: fail("build.sh nonsense exits %d, want 2" % rc)
            # inside Actions an argument that is neither apk nor image is refused before any version or tag work (the scratch repository holds one commit and no tag)
            subprocess.run(["git", "-c", "user.email=a@b.test", "-c", "user.name=ci", "commit", "-q", "--allow-empty", "-m", "x"], cwd=scratch, check=True)
            rc, out = run(["nonsense"], True)
            if rc != 2 or "usage" not in out.lower(): fail("build.sh nonsense inside GitHub Actions exits %d (%s), want 2 with a usage line" % (rc, out.strip()[:80]))
            tags = subprocess.run(["git", "tag", "--list"], cwd=scratch, capture_output=True, text=True).stdout.strip()
            if tags: fail("a refused build.sh touched tags: %s" % tags)
        finally: shutil.rmtree(scratch, ignore_errors=True)
    else:
        fail("unknown check " + name)

GOOD_BUILD = """#!/usr/bin/env bash
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] || { echo "build.sh: refusing to run outside GitHub Actions" >&2; exit 2; }
[ $# -eq 1 ] || { echo "usage: build.sh apk|image" >&2; exit 2; }
case $1 in
  apk|image) ;;
  *) echo "usage: build.sh apk|image" >&2; exit 2 ;;
esac
version=$(bash .github/scripts/version.sh)
version=${version%%-g*}
git tag --force "v$version" HEAD
echo build "$1"
"""
TAG_GOOD = r"""v=$(bash .github/scripts/version.sh)
if ! out=$(gh api -X POST "repos/$GITHUB_REPOSITORY/git/refs" -f ref="refs/tags/$v" -f sha="$GITHUB_SHA" 2>&1); then
  case $out in *"Reference already exists"*) ;; *)
    tip=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/$GITHUB_REF_NAME" --jq .object.sha) || { echo "$out" >&2; exit 1; }
    [ "$tip" != "$GITHUB_SHA" ] || { echo "$out" >&2; exit 1; }
    echo "::notice::tag $v not created: the create was refused ($out) and $GITHUB_REF_NAME has moved past $GITHUB_SHA"; exit 0 ;; esac
  have=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/$v" --jq .object.sha)
  [ "$have" = "$GITHUB_SHA" ] || { echo "tag $v exists at $have, not $GITHUB_SHA" >&2; exit 1; }
fi
"""
EMS_TXT = r"""      - name: ems
        run: |
          jq -n --arg p "$(cat out/production.digest)" --arg f "$(cat out/fips.digest)" '{"image-production": $p, "image-fips": $f}' > "$RUNNER_TEMP/digests.json"
          bash bin/check-fips.sh --images out --digests "$RUNNER_TEMP/digests.json" --out "$RUNNER_TEMP/fips"
"""
def q(s): return json.dumps(s)
def gen(base):
    os.makedirs(base + "/.github/workflows", exist_ok=True); os.makedirs(base + "/.github/policy", exist_ok=True)
    L = ["name: CI", "", "on:", "  push:", "    branches: ['**', '!release-merge-tmp/**']", "",
         "concurrency:", "  group: " + GROUP, "  cancel-in-progress: ${{ %s }}" % CANCEL, "",
         "permissions:", "  contents: read", "", "jobs:", "  build:", "    name: build (${{ matrix.chip }})", "    if: %s" % IF, "    runs-on: ${{ matrix.runner }}",
         "    strategy:", "      fail-fast: false", "      matrix:", "        chip: [amd64, arm64]", "        include:", "          - chip: amd64", "            runner: ubuntu-24.04",
         "          - chip: arm64", "            runner: ubuntu-24.04-arm", "    permissions:", "      contents: read", "      security-events: write", "    steps:"]
    BLOCK = ["      - name: ci-workflow-test", "        run: bash .github/agent/tests/ci-workflow-test.sh", "      - name: rescan-statement-test", "        run: bash bin/rescan-statement-test.sh",
          "      - name: build - install go", "        run: bash bin/install-scanner.sh go",
          "      - name: build - install melange", "        run: bash bin/install-build-tools.sh melange",
          "      - name: build - pull the archive", "        run: bash bin/archive-pull.sh --pointer build/archive.json --out archive",
          "      - name: build - host bwrap", "        run: python3 -I bin/install-host-bwrap.py --archive archive --lock build/locks/host-tools.lock --root host-tools",
          "      - name: build - the apks", "        run: bash .github/scripts/build.sh apk",
          "      - name: build - hand on", "        uses: actions/upload-artifact@%s %s" % (SHA["actions/upload-artifact"], ACTIONS["actions/upload-artifact"]),
          "        with:", "          name: apk-${{ matrix.chip }}", "          path: out"]
    for i, (kind, needle, exact, cond, w) in enumerate(STEPS):
        if kind == U:
            L.append("      - name: step %d" % (i + 1)); L.append("        uses: %s@%s %s" % (needle, SHA[needle], ACTIONS[needle]))
        else:
            L.append("      - name: step %d" % (i + 1)); L.append("        run: " + q(" ; ".join(needle)))
        if cond: L.append("        if: " + cond)
        if w:
            w = dict(w)
            if needle == "actions/setup-go": w["check-latest"] = True
            if needle == "actions/upload-artifact": w["path"] = "|\n            /tmp/root.out\n            /tmp/req.out"
            L.append("        with:")
            for k, v in w.items():
                L.append("          %s: %s" % (k, v if k == "path" else (q(v) if isinstance(v, str) else json.dumps(v))))
        if kind == R and needle == ["bash bin/version-script-test.sh"]: L += BLOCK   # the test steps of D5 and the build block come right after the version suite, before the amd64-only steps
    DL = "actions/download-artifact@%s %s" % (SHA["actions/download-artifact"], ACTIONS["actions/download-artifact"])
    L += ["  candidate:", "    name: candidate", "    needs: build", "    if: %s" % CIF, "    runs-on: ubuntu-24.04", "    permissions:", "      contents: write", "      packages: write",
          "    env:", "      PACKAGE: ghcr.io/fosterstack/cache-candidates", "    steps:",
          "      - uses: actions/checkout@%s %s" % (SHA["actions/checkout"], ACTIONS["actions/checkout"]),
          "      - name: apko", "        run: bash bin/install-build-tools.sh apko",
          "      - name: archive", "        run: bash bin/archive-pull.sh --pointer build/archive.json --out archive",
          "      - uses: " + DL, "        with:", "          name: apk-amd64", "          path: apk", "      - uses: " + DL, "        with:", "          name: apk-arm64", "          path: apk",
          "      - name: images", "        run: bash .github/scripts/build.sh image",
          "      - name: grype", "        run: ./bin/install-scanner.sh grype", "      - name: osv install", "        run: bash bin/install-scanner.sh osv-scanner",
          "      - name: tars", "        run: ./bin/layout-archive.sh out/production amd64 /tmp/a.tar ref",
          "      - name: grype scan", "        run: for a in dist/*.tar.gz; do ./bin/grype-scan.sh file:$a $a; done",
          "      - name: osv scan", "        run: |"] + [("          " + l) if l else "" for l in OSV_GOOD.splitlines()] + [
          EMS_TXT.rstrip("\n"),
          "      - name: login", "        if: ${{ !startsWith(github.ref_name, 'dependabot/') }}", "        run: skopeo login ghcr.io -u \"$GITHUB_ACTOR\" --password-stdin <<< \"$GITHUB_TOKEN\"",
          "      - name: copy", "        if: ${{ !startsWith(github.ref_name, 'dependabot/') }}",
          "        run: |", "          v=$(bash .github/scripts/version.sh)", "          skopeo copy --all oci:out/production docker://${PACKAGE}:${v}", "          skopeo copy --all oci:out/fips docker://${PACKAGE}:${v}-fips",
          "      - name: tag", "        if: ${{ !startsWith(github.ref_name, 'dependabot/') }}", "        env:", "          GH_TOKEN: ${{ github.token }}", "        run: |"] + [("          " + l) if l else "" for l in TAG_GOOD.splitlines()] + [
          "  ci:", "    name: ci (${{ matrix.chip }})", "    needs: [build, candidate]", "    if: %s" % CIJ, "    runs-on: ubuntu-24.04", "    strategy:", "      fail-fast: false", "      matrix:", "        chip: [amd64, arm64]",
          "    permissions:", "      contents: read", "    steps:", "      - name: the scan verdict", "        env:", "          BUILD: ${{ needs.build.result }}", "          CANDIDATE: ${{ needs.candidate.result }}",
          "          BRANCH: ${{ github.ref_name }}", "        run: |"] + [("          " + l) if l else "" for l in VERDICT_GOOD.splitlines()]
    open(base + "/.github/workflows/ci.yml", "w").write("\n".join(L) + "\n")
    open(base + "/.github/workflows/release.yml", "w").write("name: Release\non:\n  push:\n    tags:\n      - 'v*.*.*'\n    branches: [main]\njobs:\n  decide:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hi\n")
    os.makedirs(base + "/.github/scripts", exist_ok=True)
    open(base + "/.github/scripts/version.sh", "w").write("#!/usr/bin/env bash\necho 0.4.0-gabcdef123456\n")
    with open(base + "/.github/scripts/build.sh", "w") as f:
        f.write(GOOD_BUILD)
    os.chmod(base + "/.github/scripts/build.sh", 0o755)
    rc = [{"context": c, "integration_id": 15368, "scope": "push"} for c in ("ci (amd64)", "ci (arm64)", "candidate")]
    json.dump({"comment": ["stand-in"], "required_checks": rc}, open(base + "/.github/policy/required-checks.json", "w"), indent=2)

def ind(s): return "".join(("          " + l) if l.strip() else l for l in s.splitlines(True))
def mut(kind, base):
    p = base + "/.github/workflows/ci.yml"; t = open(p).read()
    pol = base + "/.github/policy/required-checks.json"
    def sub(a, b, count=1):
        nonlocal t
        if a not in t: fail("mutation %s: anchor %r not found" % (kind, a))
        t = t.replace(a, b, count)
    if kind == "pr-trigger": sub(
        "branches: ['**', '!release-merge-tmp/**']",
        "branches: ['**', '!release-merge-tmp/**']\n  pull_request:")
    elif kind == "tags-trigger": sub(
        "branches: ['**', '!release-merge-tmp/**']",
        "branches: ['**', '!release-merge-tmp/**']\n    tags: ['v*']")
    elif kind == "exclusion-dropped": sub("['**', '!release-merge-tmp/**']", "['**']")
    elif kind == "main-only": sub("['**', '!release-merge-tmp/**']", "[main]")
    elif kind == "schedule": sub(
        "    branches: ['**', '!release-merge-tmp/**']\n",
        "    branches: ['**', '!release-merge-tmp/**']\n  schedule:\n    - cron: '1 1 * * *'\n")
    elif kind == "dispatch": sub(
        "    branches: ['**', '!release-merge-tmp/**']\n",
        "    branches: ['**', '!release-merge-tmp/**']\n  workflow_dispatch:\n")
    elif kind == "workflow-call": sub(
        "    branches: ['**', '!release-merge-tmp/**']\n",
        "    branches: ['**', '!release-merge-tmp/**']\n  workflow_call:\n")
    elif kind == "second-job": t += "  other:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hi\n"
    elif kind == "needs": sub("    runs-on: ${{ matrix.runner }}", "    needs: other\n    runs-on: ${{ matrix.runner }}")
    elif kind == "latest-runner": sub("runner: ubuntu-24.04\n", "runner: ubuntu-latest\n")
    elif kind == "arm-runner-wrong": sub("runner: ubuntu-24.04-arm", "runner: ubuntu-24.04")
    elif kind == "no-arm": sub("chip: [amd64, arm64]", "chip: [amd64]"); sub("          - chip: arm64\n            runner: ubuntu-24.04-arm\n", "")
    elif kind == "fail-fast": sub("fail-fast: false", "fail-fast: true")
    elif kind == "job-name": sub("name: build (${{ matrix.chip }})", "name: build")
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
    elif kind == "suite-changed": sub('"bash .github/agent/tests/govulncheck-fixtures-test.sh"', '"bash .github/agent/tests/govulncheck-fixtures-test.sh || true"')
    elif kind == "suite-if": sub('        run: "bash bin/check-file-allowlist-test.sh"\n', '        run: "bash bin/check-file-allowlist-test.sh"\n        if: github.ref_name == \'develop\'\n')
    elif kind == "gotest-amd-only": sub('        run: "go vet ./..."\n', '        run: "go vet ./..."\n        if: matrix.chip == \'amd64\'\n')
    elif kind == "lint-no-chip": sub('        run: "go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0"\n        if: matrix.chip == \'amd64\'\n', '        run: "go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0"\n')
    elif kind == "chip-loose": sub("if: matrix.chip == 'amd64'\n", "if: ${{ matrix.chip == 'amd64' }}\n")
    elif kind == "version-always": sub("        if: github.ref_name != 'main'\n", "")
    elif kind == "version-test-skipped": sub('        run: "bash bin/version-script-test.sh"\n', '        run: "bash bin/version-script-test.sh"\n        if: github.ref_name != \'main\'\n')
    elif kind == "no-version-test": sub('      - name: step 28\n        run: "bash bin/version-script-test.sh"\n', "")
    elif kind == "codeql-first":
        i = t.index("      - name: step 34\n"); e = t.index("  candidate:\n")
        blk = t[i:e]; t = t[:i] + t[e:]; j = t.index("      - name: step 30\n"); t = t[:j] + blk + t[j:]
    elif kind == "amd-block-split":
        k = t.index("uses: github/codeql-action/autobuild"); k = t.rindex("      - name:", 0, k); t = t[:k] + '      - name: between\n        run: "echo done"\n' + t[k:]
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
    elif kind == "concurrency-old": sub("group: " + GROUP, "group: ci-${{ github.ref }}")   # a develop or hotfix push waits behind, or is replaced by, the next one
    elif kind == "group-run-id-always": sub("group: " + GROUP, "group: ci-${{ github.run_id }}")   # a feature push never cancels the older run
    elif kind == "group-fixed": sub("group: " + GROUP, "group: ci")
    elif kind == "cancel-never": sub("cancel-in-progress: ${{ %s }}" % CANCEL, "cancel-in-progress: false")
    elif kind == "cancel-literal-string-true": sub("cancel-in-progress: ${{ %s }}" % CANCEL, "cancel-in-progress: 'true'")
    elif kind == "cancel-forgets-main": sub("github.ref_name == 'main' || ", "", 2)
    elif kind == "cancel-forgets-release": sub(" || startsWith(github.ref_name, 'release/')", "", 2)
    elif kind == "cancel-forgets-hotfix-only": a, _, b = t.rpartition(" || startsWith(github.ref_name, 'hotfix/')"); t = a + b
    elif kind == "cancel-always": sub("cancel-in-progress: ${{ %s }}" % CANCEL, "cancel-in-progress: true")
    elif kind == "cancel-no-hotfix": sub(" || startsWith(github.ref_name, 'hotfix/')", "", 2)
    elif kind == "policy-old": rc = json.load(open(pol)); rc["required_checks"].append({"context": "test", "integration_id": 15368, "scope": "push"}); json.dump(rc, open(pol, "w"))
    elif kind == "policy-no-arm": rc = json.load(open(pol)); rc["required_checks"] = [r for r in rc["required_checks"] if r["context"] != "ci (arm64)"]; json.dump(rc, open(pol, "w"))
    elif kind == "policy-no-scan": rc = json.load(open(pol)); rc["required_checks"] = [r for r in rc["required_checks"] if r["context"] != "scan"]; json.dump(rc, open(pol, "w"))
    elif kind == "policy-integration": rc = json.load(open(pol)); rc["required_checks"][0]["integration_id"] = 1; json.dump(rc, open(pol, "w"))
    elif kind == "policy-scope": rc = json.load(open(pol)); rc["required_checks"][1]["scope"] = "pull_request"; json.dump(rc, open(pol, "w"))
    elif kind == "workflow-name": sub("name: CI\n", "name: ci\n")
    elif kind == "no-candidate": t = t[:t.index("  candidate:\n")]
    elif kind == "cand-name": sub("    name: candidate\n", "    name: candidate (scan)\n")
    elif kind == "cand-no-needs": sub("    needs: build\n", "")
    elif kind == "cand-runner": sub("    needs: build\n    if: " + CIF + "\n    runs-on: ubuntu-24.04\n", "    needs: build\n    if: " + CIF + "\n    runs-on: ubuntu-24.04-arm\n")
    elif kind == "cand-if": sub("    needs: build\n    if: " + CIF + "\n", "    needs: build\n    if: " + CIF + " && github.ref_name != 'develop'\n")
    elif kind == "cand-plain-if": sub("    needs: build\n    if: " + CIF + "\n", "    needs: build\n    if: " + IF + "\n")
    elif kind == "cand-no-if": sub("    needs: build\n    if: " + CIF + "\n", "    needs: build\n")
    elif kind == "cand-wrong-needs": sub("    needs: build\n", "    needs: other\n")
    elif kind == "d-block-after-amd":
        i = t.index("      - name: build - install go\n"); j = t.index("      - name: step %s\n" % NEXT_AFTER_VERSION_TEST); blk = t[i:j]; t = t[:i] + t[j:]; k = t.index("  candidate:\n"); t = t[:k] + blk + t[k:]
    elif kind == "d-d5-after-build":
        i = t.index("      - name: ci-workflow-test\n"); j = t.index("      - name: build - install go\n"); blk = t[i:j]; t = t[:i] + t[j:]; k = t.index("      - name: build - the apks\n"); k = t.index("      - name: step %s\n" % NEXT_AFTER_VERSION_TEST); t = t[:k] + blk + t[k:]
    elif kind == "d-drop-pull": sub("      - name: build - pull the archive\n        run: bash bin/archive-pull.sh --pointer build/archive.json --out archive\n", "")
    elif kind == "d-drop-build": sub("      - name: build - the apks\n        run: bash .github/scripts/build.sh apk\n", "")
    elif kind == "d-build-args": sub("run: bash .github/scripts/build.sh apk", "run: bash .github/scripts/build.sh apk --extra")
    elif kind == "d-upload-name": sub("          name: apk-${{ matrix.chip }}\n", "          name: apk\n")
    elif kind == "d-upload-path": sub("          path: out\n", "          path: out/x86_64\n")
    elif kind == "d-witness": sub("run: bash .github/scripts/build.sh apk", "run: witness run -- bash .github/scripts/build.sh apk")
    elif kind == "d-no-bwrap": sub("      - name: build - host bwrap\n        run: python3 -I bin/install-host-bwrap.py --archive archive --lock build/locks/host-tools.lock --root host-tools\n", "")
    elif kind == "d-no-melange": sub("      - name: build - install melange\n        run: bash bin/install-build-tools.sh melange\n", "")
    elif kind == "d-crane": sub("      - name: build - install melange\n", "      - name: build - install crane\n        run: bash bin/install-scanner.sh crane\n      - name: build - install melange\n")
    elif kind == "d-aws-cli": sub("      - name: build - install melange\n", "      - name: build - install aws\n        run: bash bin/install-scanner.sh aws-cli\n      - name: build - install melange\n")
    elif kind == "c-crane-install": sub("      - name: archive\n", "      - name: crane\n        run: bash bin/install-scanner.sh crane\n      - name: archive\n")
    elif kind == "d-go-amd-only": sub("        run: bash bin/install-scanner.sh go\n      - name: build - install melange", "        run: bash bin/install-scanner.sh go\n        if: matrix.chip == 'amd64'\n      - name: build - install melange")
    elif kind == "d-build-chip": sub("        run: bash .github/scripts/build.sh apk\n", "        run: bash .github/scripts/build.sh apk\n        if: matrix.chip == 'arm64'\n")
    elif kind == "d-build-before-pull":
        a = "      - name: build - the apks\n        run: bash .github/scripts/build.sh apk\n"; sub(a, ""); sub("      - name: build - install go\n", a + "      - name: build - install go\n")
    elif kind == "d5-no-ciw": sub("      - name: ci-workflow-test\n        run: bash .github/agent/tests/ci-workflow-test.sh\n", "")
    elif kind == "d5-no-rescan": sub("      - name: rescan-statement-test\n        run: bash bin/rescan-statement-test.sh\n", "")
    elif kind == "d5-soft": sub("run: bash bin/rescan-statement-test.sh", "run: bash bin/rescan-statement-test.sh || true")
    elif kind == "d5-if": sub("        run: bash .github/agent/tests/ci-workflow-test.sh\n", "        run: bash .github/agent/tests/ci-workflow-test.sh\n        if: matrix.chip == 'amd64'\n")
    elif kind == "c-perm-extra": sub("      packages: write\n    env:", "      packages: write\n      issues: write\n    env:")
    elif kind == "c-perm-id": sub("      packages: write\n    env:", "      packages: write\n      id-token: write\n    env:")
    elif kind == "c-perm-no-packages": sub("      packages: write\n", "")
    elif kind == "c-crane-push": sub("      - name: tag\n", "      - name: crane\n        run: crane push out/production x\n      - name: tag\n")
    elif kind == "c-crane-copy": sub("skopeo copy --all oci:out/production", "crane copy oci:out/production")
    elif kind == "c-docker-login": sub("      - name: login\n", "      - uses: docker/login-action@" + "0" * 40 + " # v3.0.0\n      - name: login\n")
    elif kind == "c-no-all": sub("skopeo copy --all oci:out/production", "skopeo copy oci:out/production")
    elif kind == "c-copy-no-dep": sub("      - name: copy\n        if: ${{ !startsWith(github.ref_name, 'dependabot/') }}\n", "      - name: copy\n")
    elif kind == "c-login-no-dep": sub("      - name: login\n        if: ${{ !startsWith(github.ref_name, 'dependabot/') }}\n", "      - name: login\n")
    elif kind == "c-tag-no-dep": sub("      - name: tag\n        if: ${{ !startsWith(github.ref_name, 'dependabot/') }}\n", "      - name: tag\n")
    elif kind == "c-push-before-scan":
        i = t.index("      - name: login\n"); j = t.index("      - name: tag\n"); blk = t[i:j]; t = t[:i] + t[j:]; k = t.index("      - name: tars\n"); t = t[:k] + blk + t[k:]
    elif kind == "c-no-fips": sub("          skopeo copy --all oci:out/fips docker://${PACKAGE}:${v}-fips\n", "")
    elif kind == "c-other-package": sub("PACKAGE: ghcr.io/fosterstack/cache-candidates", "PACKAGE: ghcr.io/fosterstack/cache")
    elif kind == "c-one-download": sub("      - uses: actions/download-artifact@" + SHA["actions/download-artifact"] + " # v8.0.2\n        with:\n          name: apk-arm64\n          path: apk\n", "")
    elif kind == "c-download-path": sub("          name: apk-arm64\n          path: apk\n", "          name: apk-arm64\n          path: apk/arm\n")
    elif kind == "c-image-args": sub("run: bash .github/scripts/build.sh image", "run: bash .github/scripts/build.sh image --fast")
    elif kind == "c-no-grype-scan": sub("./bin/grype-scan.sh", "echo")
    elif kind == "c-no-tars": sub("./bin/layout-archive.sh", "echo")
    elif kind == "c-no-apko": sub("      - name: apko\n        run: bash bin/install-build-tools.sh apko\n", "")
    elif kind == "c-aws-present": sub("      - name: tars\n", "      - uses: aws-actions/configure-aws-credentials@dc15517bef6b1d2dbba9c6871a971c61ecfbc08e # v6.3.2\n        with:\n          role-to-assume: arn:aws:iam::1:role/x\n          aws-region: us-east-1\n      - name: tars\n")
    elif kind == "c-inspector-left": sub("      - name: tars\n", "      - name: inspector\n        run: inspector-sbomgen container --image a.tar --outfile s.json\n      - name: tars\n")
    elif kind == "c-inspector-env": sub("      PACKAGE: ghcr.io/fosterstack/cache-candidates\n", "      INSPECTOR_REGION: us-east-1\n      PACKAGE: ghcr.io/fosterstack/cache-candidates\n")
    elif kind == "c-no-osv-install": sub("      - name: osv install\n        run: bash bin/install-scanner.sh osv-scanner\n", "")
    elif kind == "c-osv-install-unpinned": sub("run: bash bin/install-scanner.sh osv-scanner", "run: go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.0.0")
    elif kind == "c-push-before-osv":
        i = t.index("      - name: login\n"); j = t.index("      - name: tag\n"); blk = t[i:j]; t = t[:i] + t[j:]; k = t.index("      - name: osv scan\n"); t = t[:k] + blk + t[k:]
    elif kind == "c-tag-local": sub('-f ref="refs/tags/$v"', '-f ref="$v"')
    elif kind == "c-tag-with-v": sub('-f ref="refs/tags/$v"', '-f ref="refs/tags/v$v"')
    elif kind == "c-tag-stripped": sub('v=$(bash .github/scripts/version.sh)\n          if ! out=$(gh api', 'v=$(bash .github/scripts/version.sh | sed s/-g.*//)\n          if ! out=$(gh api')
    elif kind == "c-tag-git-push": sub(ind(TAG_GOOD), ind('git push origin "HEAD:refs/tags/$(bash .github/scripts/version.sh)"\n'))
    elif kind == "c-tag-push-extra": sub("      - name: tag\n", "      - name: push\n        run: git push origin HEAD\n      - name: tag\n")
    elif kind == "c-tag-head": sub('-f sha="$GITHUB_SHA"', '-f sha="$(git rev-parse HEAD)"')
    elif kind == "c-tag-head-word": sub('-f sha="$GITHUB_SHA"', '-f sha=HEAD')
    elif kind == "c-tag-exists-ignored": sub('[ "$have" = "$GITHUB_SHA" ] || { echo "tag $v exists at $have, not $GITHUB_SHA" >&2; exit 1; }', 'true')
    elif kind == "c-tag-exists-fails": sub('case $out in *"Reference already exists"*) ;; *)', 'case $out in *)')
    elif kind == "c-tag-error-passes": sub('.object.sha) || { echo "$out" >&2; exit 1; }\n              [ "$tip"', '.object.sha) || exit 0\n              [ "$tip"')   # an unreadable tip passes
    elif kind == "c-tag-no-tip-read": sub(ind('''    tip=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/$GITHUB_REF_NAME" --jq .object.sha) || { echo "$out" >&2; exit 1; }
    [ "$tip" != "$GITHUB_SHA" ] || { echo "$out" >&2; exit 1; }
'''), "")   # any refusal passes with a notice, the tip never read
    elif kind == "c-tag-tip-inverted": sub('[ "$tip" != "$GITHUB_SHA" ]', '[ "$tip" = "$GITHUB_SHA" ]')   # tolerated while the tip is still the run's commit
    elif kind == "c-tag-no-token": sub("        env:\n          GH_TOKEN: ${{ github.token }}\n        run: |\n          v=$(bash", "        run: |\n          v=$(bash")
    elif kind == "c-tag-other-token": sub("GH_TOKEN: ${{ github.token }}", "GH_TOKEN: ${{ secrets.TAG_TOKEN }}")
    elif kind == "c-tag-before-scan":
        i = t.index("      - name: tag\n"); j = t.index("  ci:\n"); blk = t[i:j]; t = t[:i] + t[j:]; k = t.index("      - name: tars\n"); t = t[:k] + blk + t[k:]
    elif kind == "c-perm-workflows": sub("      packages: write\n    env:", "      packages: write\n      workflows: write\n    env:")
    elif kind == "c-failfast-true": sub("    strategy:\n      fail-fast: false\n      matrix:\n        chip: [amd64, arm64]\n    permissions:\n      contents: read\n    steps:\n      - name: the scan verdict", "    strategy:\n      fail-fast: true\n      matrix:\n        chip: [amd64, arm64]\n    permissions:\n      contents: read\n    steps:\n      - name: the scan verdict")
    elif kind == "c-failfast-missing": sub("    strategy:\n      fail-fast: false\n      matrix:\n        chip: [amd64, arm64]\n    permissions:\n      contents: read\n    steps:\n      - name: the scan verdict", "    strategy:\n      matrix:\n        chip: [amd64, arm64]\n    permissions:\n      contents: read\n    steps:\n      - name: the scan verdict")
    elif kind == "c-copy-stripped": sub("          v=$(bash .github/scripts/version.sh)\n", "          v=$(bash .github/scripts/version.sh); v=${v%%-g*}\n")
    elif kind.startswith("osvb-"):   # the OSV-Scanner step broken in one way (the stand-in script is judged by running it)
        a, b = OSV_BROKEN[kind[len("osvb-"):]]
        if a not in OSV_GOOD: fail("mutation %s: anchor not in the stand-in script" % kind)
        sub(ind(OSV_GOOD), ind(OSV_GOOD.replace(a, b, 1)))
    elif kind.startswith("v-"):   # the verdict job broken in one way (its script is judged by running it)
        V = VERDICT_GOOD
        if kind == "v-no-candidate": sub(ind(V), ind(V.replace('[ "$CANDIDATE" = "$want" ] || { echo "candidate: $CANDIDATE, want $want" >&2; exit 1; }\n', "")))
        elif kind == "v-no-build": sub(ind(V), ind(V.replace('[ "$BUILD" = success ] || { echo "build: $BUILD" >&2; exit 1; }\n', "")))
        elif kind == "v-main-no-skipped": sub(ind(V), ind(V.replace("want=skipped", "want=success")))
        elif kind == "v-nonmain-skipped-ok": sub(ind(V), ind(V.replace('[ "$CANDIDATE" = "$want" ] ||', '[ "$CANDIDATE" = "$want" ] || [ "$CANDIDATE" = skipped ] ||')))
        elif kind == "v-main-any-candidate": sub(ind(V), ind(V.replace('want=skipped', 'want=$CANDIDATE')))
        elif kind == "v-interpolated": sub(ind(V), ind(V.replace('[ "$BUILD" = success ]', '[ "${{ needs.build.result }}" = success ]')))
        elif kind == "v-always-true": sub(ind(V), ind("exit 0\n" + V))
        elif kind == "v-no-always": sub("    if: " + CIJ + "\n", "    if: " + IF + "\n")
        elif kind == "v-only-always": sub("    if: " + CIJ + "\n", "    if: always()\n")
        elif kind == "v-checkout": sub("    steps:\n      - name: the scan verdict\n", "    steps:\n      - uses: actions/checkout@" + SHA["actions/checkout"] + " " + ACTIONS["actions/checkout"] + "\n      - name: the scan verdict\n")
        elif kind == "v-token-write": sub("      contents: read\n    steps:\n      - name: the scan verdict", "      contents: write\n    steps:\n      - name: the scan verdict")
        elif kind == "v-two-steps": sub(ind(V), ind(V) + "      - run: echo more\n")
        elif kind == "v-name": sub("  ci:\n    name: ci (${{ matrix.chip }})", "  ci:\n    name: ci")
        elif kind == "v-needs-build-only": sub("    needs: [build, candidate]\n", "    needs: build\n")
        elif kind == "v-needs-candidate-only": sub("    needs: [build, candidate]\n", "    needs: candidate\n")
        elif kind == "v-arm-runner": sub("    runs-on: ubuntu-24.04\n    strategy:\n      fail-fast: false\n      matrix:\n        chip: [amd64, arm64]\n", "    runs-on: ubuntu-24.04-arm\n    strategy:\n      fail-fast: false\n      matrix:\n        chip: [amd64, arm64]\n")
        elif kind == "v-one-chip": sub("    strategy:\n      fail-fast: false\n      matrix:\n        chip: [amd64, arm64]\n    permissions:\n      contents: read\n    steps:\n      - name: the scan verdict", "    strategy:\n      fail-fast: false\n      matrix:\n        chip: [amd64]\n    permissions:\n      contents: read\n    steps:\n      - name: the scan verdict")
        elif kind == "v-skips-main": sub("    if: " + CIJ + "\n", "    if: " + CIJ + " && github.ref_name != 'main'\n")
        elif kind == "v-env-token": sub("          BRANCH: ${{ github.ref_name }}\n", "          BRANCH: ${{ github.ref_name }}\n          T: ${{ secrets.X }}\n")
        else: fail("unknown mutation " + kind)
    elif kind.startswith("ems-"):   # the check-fips step (REQ-REL-004-AC11) broken in one way
        if kind == "ems-missing": sub(EMS_TXT, "")
        elif kind == "ems-before-scan": sub(EMS_TXT, ""); sub("      - name: grype scan\n", EMS_TXT + "      - name: grype scan\n")
        elif kind == "ems-after-copy": sub(EMS_TXT, ""); sub("      - name: tag\n", EMS_TXT + "      - name: tag\n")
        elif kind == "ems-in-build": sub(EMS_TXT, ""); sub("  candidate:\n", EMS_TXT + "  candidate:\n")
        elif kind == "ems-if": sub("      - name: ems\n", "      - name: ems\n        if: github.ref_name != 'develop'\n")
        elif kind == "ems-continue": sub("      - name: ems\n", "      - name: ems\n        continue-on-error: true\n")
        elif kind == "ems-other-images": sub("--images out", "--images other")
        elif kind == "ems-no-digests": sub(' --digests "$RUNNER_TEMP/digests.json"', "")
        elif kind == "ems-no-out": sub(' --out "$RUNNER_TEMP/fips"', "")
        elif kind == "ems-echo": sub("bash bin/check-fips.sh", "echo bin/check-fips.sh")
        elif kind == "ems-soft": sub('--out "$RUNNER_TEMP/fips"\n', '--out "$RUNNER_TEMP/fips" || true\n')
        elif kind == "ems-twice": sub(EMS_TXT, EMS_TXT + EMS_TXT)
        elif kind == "ems-curl": sub("          bash bin/check-fips.sh", "          curl -fsSL https://example.test/x -o x\n          bash bin/check-fips.sh")
        elif kind == "ems-token": sub("          bash bin/check-fips.sh", '          echo "${{ github.token }}" > /dev/null\n          bash bin/check-fips.sh')
        elif kind == "ems-uses-before": sub(EMS_TXT, "      - uses: actions/cache@" + "2" * 40 + " # v4.0.0\n" + EMS_TXT)
        elif kind == "ems-install-before": sub(EMS_TXT, "      - name: ems tool\n        run: bash bin/install-scanner.sh jq\n" + EMS_TXT)
        else: fail("unknown mutation " + kind)
    elif kind == "c-no-grype-install": sub("        run: ./bin/install-scanner.sh grype\n", "        run: echo grype\n")
    elif kind == "c-tag-branch": sub('-f ref="refs/tags/$v"', '-f ref="refs/heads/x"')
    elif kind == "c-witness": sub("      - name: tars\n", "      - name: tars\n        env:\n          W: witness\n")
    elif kind == "c-download-tag-pin": sub("actions/download-artifact@" + SHA["actions/download-artifact"] + " # v8.0.2", "actions/download-artifact@v8", 1)
    elif kind == "c-download-other-sha": sub("actions/download-artifact@" + SHA["actions/download-artifact"], "actions/download-artifact@" + "1" * 40, 1)
    elif kind == "c-new-action": sub("      - name: tars\n", "      - uses: actions/cache@" + "2" * 40 + " # v4.0.0\n      - name: tars\n")
    elif kind == "scan-file": open(base + "/.github/workflows/scan.yml", "w").write("name: scan\n")
    elif kind == "scan-named": open(base + "/.github/workflows/other.yml", "w").write("jobs:\n  s:\n    uses: ./.github/workflows/scan.yml\n")
    elif kind == "release-neg-back":   # the exclusion of candidate tags re-added: candidate tags have no v now
        rp = base + "/.github/workflows/release.yml"; s = open(rp).read(); open(rp, "w").write(s.replace("      - 'v*.*.*'\n", "      - 'v*.*.*'\n      - '!v*-g*'\n"))
    elif kind == "release-neg-first":
        rp = base + "/.github/workflows/release.yml"; s = open(rp).read(); open(rp, "w").write(s.replace("      - 'v*.*.*'\n", "      - '!v*-g*'\n      - 'v*.*.*'\n"))
    elif kind == "release-other-neg":
        rp = base + "/.github/workflows/release.yml"; s = open(rp).read(); open(rp, "w").write(s.replace("      - 'v*.*.*'\n", "      - 'v*.*.*'\n      - '!v*-rc*'\n"))
    elif kind == "release-wide":
        rp = base + "/.github/workflows/release.yml"; s = open(rp).read(); open(rp, "w").write(s.replace("'v*.*.*'", "'v*'"))
    elif kind == "policy-no-candidate": rc = json.load(open(pol)); rc["required_checks"] = [r for r in rc["required_checks"] if r["context"] != "candidate"]; json.dump(rc, open(pol, "w"))
    elif kind == "policy-scan-left": rc = json.load(open(pol)); rc["required_checks"].append({"context": "scan", "integration_id": 15368, "scope": "push"}); json.dump(rc, open(pol, "w"))
    elif kind == "policy-repro-left": rc = json.load(open(pol)); rc["required_checks"].append({"context": "reproducibility", "integration_id": 15368, "scope": "push"}); json.dump(rc, open(pol, "w"))
    elif kind.startswith("b-"):  # a stand-in build.sh broken in one way
        b = base + "/.github/scripts/build.sh"; s = open(b).read()
        def bs(a, c):
            nonlocal s
            if a not in s: fail("mutation %s: anchor %r not found" % (kind, a))
            s = s.replace(a, c, 1)
        if kind == "b-not-exec": os.chmod(b, 0o644)
        elif kind == "b-no-shebang": bs("#!/usr/bin/env bash\n", "")
        elif kind == "b-sh": bs("#!/usr/bin/env bash", "#!/bin/sh")
        elif kind == "b-no-strict": bs("set -euo pipefail\n", "set -eu\n")
        elif kind == "b-witness": s += "# witness run\n"
        elif kind == "b-version-file": bs("version=$(bash .github/scripts/version.sh)", "version=$(cat VERSION)")
        elif kind == "b-describe": bs("version=$(bash .github/scripts/version.sh)", "version=$(git describe --tags)")
        elif kind == "b-refusal-1": bs("outside GitHub Actions\" >&2; exit 2", "outside GitHub Actions\" >&2; exit 1")
        elif kind == "b-refusal-text": bs("outside GitHub Actions", "here")
        elif kind == "b-no-gate": bs('[ "${GITHUB_ACTIONS:-}" = true ] || { echo "build.sh: refusing to run outside GitHub Actions" >&2; exit 2; }\n', "")
        elif kind == "b-no-argcheck": bs('[ $# -eq 1 ] || { echo "usage: build.sh apk|image" >&2; exit 2; }\n', "")
        elif kind == "b-bad-arg-ok": bs("  *) echo \"usage: build.sh apk|image\" >&2; exit 2 ;;", "  *) ;;")
        else: fail("unknown mutation " + kind)
        open(b, "w").write(s); return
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
ALL="name c1 c2 c3 c3-eval c4 c5 c6 c7 c8 c9 c10 r4 d2 d3 d4 d5 d6 d7"
for c in $ALL; do pass_ "$c" "$work/good" "control: check $c holds on the well-formed stand-in"; done

# broken KIND CHECK LABEL: the stand-in broken in one way, judged by one check
broken() { local d="$work/m-$1-$2"; rm -rf "$d"; cp -R "$work/good" "$d"; python3 -I "$work/ciw.py" mut "$1" "$d" || { bad "mutation $1 did not apply"; return; }; refuse "$2" "$d" "$3"; }
broken workflow-name name "the workflow named something other than CI is refused"
broken pr-trigger c1 "C1 a pull_request trigger is refused"
broken tags-trigger c1 "C1 a tags filter is refused"
broken main-only c1 "C1 push of main only is refused"
broken exclusion-dropped c1 "C1 the branch list without the release-merge-tmp exclusion is refused"
broken schedule c1 "C1 a schedule is refused"
broken dispatch c1 "C1 workflow_dispatch is refused"
broken workflow-call c1 "C1 workflow_call is refused"
broken second-job c2 "C2 a fourth job is refused"
broken needs c2 "C2 a needs is refused"
broken latest-runner c2 "C2 an ubuntu-latest runner for amd64 is refused"
broken arm-runner-wrong c2 "C2 the arm leg on the amd64 runner is refused"
broken no-arm c2 "C2 a matrix with only amd64 is refused"
broken fail-fast c2 "C2 fail-fast true is refused"
broken job-name c2 "C2 a build job name without the chip is refused"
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
broken amd-block-split c4 "C4 an every-chip step between the amd64-only steps is refused"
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
# R3: the group and cancel-in-progress are evaluated for develop, main, release/v0.4, hotfix/x, feature/x, bugfix/x and dependabot/x
broken concurrency-old c9 "R3 one group per ref for every branch (a develop or hotfix run waits behind the next push) is refused"
broken group-run-id-always c9 "R3 a group per run for every branch (a feature push never cancels the older run) is refused"
broken group-fixed c9 "R3 one fixed group is refused"
broken cancel-always c9 "R3 cancel-in-progress true everywhere is refused"
broken cancel-never c9 "R3 cancel-in-progress false everywhere is refused"
broken cancel-literal-string-true c9 "R3 cancel-in-progress 'true' is refused"
broken cancel-no-hotfix c9 "R3 an expression that does not know hotfix/* in group or cancel is refused"
broken cancel-forgets-hotfix-only c9 "R3 a cancel expression that forgets hotfix/* (the group still unique) is refused"
broken cancel-forgets-main c9 "R3 an expression that forgets main is refused"
broken cancel-forgets-release c9 "R3 an expression that forgets release/* is refused"
broken policy-old c10 "C10 an old required context left in the list is refused"
broken policy-no-arm c10 "C10 a list without ci (arm64) is refused"
broken policy-no-candidate c10 "C10 (D4) a list without candidate is refused"
broken policy-scan-left c10 "D4 the scan context left in the list is refused"
broken policy-repro-left c10 "D4 the reproducibility context left in the list is refused"
broken no-candidate c2 "D1 a workflow without the candidate job is refused"
broken cand-name c2 "D1 a candidate job not named exactly candidate is refused"
broken cand-no-needs c2 "D1 a candidate that does not need ci is refused"
broken cand-wrong-needs c2 "D1 a candidate that needs another job is refused"
broken cand-runner c2 "D1 a candidate on the arm runner is refused"
broken cand-if c2 "D1 a candidate with another skip condition is refused"
broken cand-plain-if c2 "D1 a candidate with ci's plain condition (it would build main) is refused"
broken cand-plain-if c3 "D1 the plain condition is refused by C3 too"
broken cand-no-if c2 "D1 a candidate with no skip condition is refused"
broken cand-if c3 "D1 the candidate's changed if is refused by C3 too"
broken d-block-after-amd d2 "D2 the build block after the amd64-only steps is refused"
broken d-d5-after-build d2 "D2 the two D5 suites after the build block are refused"
broken d-drop-pull d2 "D2 no archive pull step in ci is refused"
broken d-drop-build d2 "D2 no build.sh apk step is refused"
broken d-build-args d2 "D2 build.sh apk with another argument is refused (the step is exactly that command)"
broken d-upload-name d2 "D2 an apk artifact without the chip in its name is refused"
broken d-upload-path d2 "D2 an apk artifact from another path is refused"
broken d-witness d2 "D2 witness anywhere in ci.yml is refused"
broken d-no-bwrap d2 "D2 no install-host-bwrap step is refused"
broken d-no-melange d2 "D2 no melange install is refused"
broken d-crane d2 "R1 a crane install in the ci build job is refused (the runner has skopeo)"
broken d-aws-cli d2 "R2 an aws-cli install in the ci build job is refused (the runner has aws)"
broken c-crane-install d3 "R1 a crane install in the candidate job is refused"
broken d-go-amd-only d2 "D2 go installed on amd64 only is refused (both chips build)"
broken d-build-chip d2 "D2 build.sh apk on one chip only is refused"
broken d-build-before-pull d2 "D2 build.sh apk before the archive pull is refused"
broken d5-no-ciw d5 "D5 no step running ci-workflow-test.sh is refused"
broken d5-no-rescan d5 "D5 no step running rescan-statement-test.sh is refused"
broken d5-soft d5 "D5 a rescan-statement step with || true is refused"
broken d5-if d5 "D5 a step of one chip only is refused"
broken c-perm-extra d3 "D3 an extra candidate permission is refused"
broken c-perm-id d3 "R5 a candidate holding id-token is refused"
broken c-perm-no-packages d3 "D3 a candidate without packages: write is refused"
broken c-crane-push d3 "D3 crane push in the candidate is refused"
broken c-crane-copy d3 "D3 crane copy instead of skopeo is refused"
broken c-docker-login d3 "D3 a docker/ login action is refused"
broken c-no-all d3 "D3 skopeo copy without --all is refused"
broken c-copy-no-dep d3 "D3 a copy step that does not exclude dependabot branches is refused"
broken c-login-no-dep d3 "D3 a login step that does not exclude dependabot branches is refused"
broken c-tag-no-dep d3 "D3 a tag push that does not exclude dependabot branches is refused"
broken c-push-before-scan d3 "D3 a push before the scan steps is refused"
broken c-no-fips d3 "D3 no -fips copy is refused"
broken c-other-package d3 "D3 a push to another package is refused"
broken c-one-download d3 "D3 only one apk artifact downloaded is refused"
broken c-download-path d3 "D3 an apk artifact downloaded to another path is refused"
broken c-image-args d3 "D3 build.sh image with another argument is refused"
broken c-no-grype-scan d3 "D3 no grype-scan step is refused"
broken c-no-tars d3 "D3 no layout-archive tars step is refused"
broken c-no-apko d3 "D3 no apko install is refused"
broken c-aws-present d3 "R5 a cloud role step (configure-aws-credentials) in the candidate is refused"
broken c-aws-present c7 "R5 the configure-aws-credentials action is no longer on the action allowlist"
broken c-inspector-left d3 "R5 an Inspector step left in the candidate is refused"
broken c-inspector-env d3 "R5 an INSPECTOR_ variable left in the candidate is refused"
broken c-no-osv-install d3 "R5 no osv-scanner install step is refused"
broken c-osv-install-unpinned d3 "R5 osv-scanner installed another way than bin/install-scanner.sh is refused"
broken c-push-before-osv d3 "R5 a push before the OSV-Scanner step is refused"
broken c-tag-local d3 "R2 pushing a local tag by name (build.sh no longer leaves one) is refused"
broken c-tag-with-v d3 "R2 a git tag with a leading v (only the owner's release tags start with v) is refused"
broken c-tag-stripped d3 "R2 a git tag without the -g<hash> is refused"
broken c-tag-git-push d3 "R6 the old git push of the tag is refused"
broken c-tag-push-extra d3 "R6 any candidate step that runs git push is refused"
broken c-tag-head d3 "R6 a tag at HEAD (git rev-parse HEAD) instead of the run sha is refused"
broken c-tag-head-word d3 "R6 a tag at sha=HEAD instead of the run sha is refused"
broken c-tag-exists-ignored d3 "R6 a ref that already exists at another commit passing is refused when the step is run"
broken c-tag-exists-fails d3 "R6 a ref that already exists at the same commit failing is refused when the step is run"
broken c-tag-error-passes d3 "R6 a POST refused for another reason passing is refused when the step is run"
broken c-tag-no-tip-read d3 "R6 a refusal tolerated without reading the branch tip is refused when the step is run"
broken c-tag-tip-inverted d3 "R6 a refusal tolerated while the branch tip is still the run's commit is refused when the step is run"
broken c-tag-no-token d3 "R6 a tag step without GH_TOKEN is refused"
broken c-tag-other-token d3 "R6 a tag step with another token than github.token is refused"
broken c-tag-before-scan d3 "R6 a tag step before the scan steps and the copies is refused"
broken c-perm-workflows d3 "R6 a candidate holding workflows: write is refused"
broken c-failfast-true r4 "R7 a ci verdict job with fail-fast true is refused"
broken c-failfast-missing r4 "R7 a ci verdict job with no fail-fast is refused"
broken c-copy-stripped d3 "R2 registry tags without the -g<hash> are refused"
for k in osv-exit-ignored osv-stops-at-first-finding osv-exit-0-findings-unjudged osv-exit-1-unjudged osv-vex-not-applied osv-vex-verdict-ignored osv-no-variant osv-no-platform osv-zero-packages-pass osv-no-go-modules osv-no-root-module osv-final-verdict-dropped; do
  broken "osvb-$k" d3 "R5 an OSV-Scanner step broken as $k is refused when it is run"
done
broken v-no-candidate r4 "R4 a ci verdict that ignores the candidate's result is refused"
broken v-no-build r4 "R4 a ci verdict that ignores the build's result is refused"
broken v-main-no-skipped r4 "R4 a ci verdict that does not accept a skipped candidate on main is refused"
broken v-main-any-candidate r4 "R4 a ci verdict that accepts any candidate result on main is refused"
broken v-nonmain-skipped-ok r4 "R4 a ci verdict that accepts a skipped candidate off main is refused"
broken v-interpolated r4 "R4 a ci verdict with a result interpolated into the script is refused"
broken v-always-true r4 "R4 a ci verdict that ends in exit 0 is refused"
broken v-no-always r4 "R4 a ci job without always() is refused"
broken v-only-always r4 "R4 a ci job whose if is always() alone (it would run on a push with no commit) is refused"
broken v-skips-main r4 "R4 a ci job that does not run on main is refused"
broken v-checkout r4 "R4 a ci job with a checkout is refused"
broken v-token-write r4 "R4 a ci job with a token beyond contents read is refused"
broken v-two-steps r4 "R4 a ci job with a second step is refused"
broken v-name r4 "R4 a ci job whose check is not named ci (<chip>) is refused"
broken v-needs-build-only r4 "R4 a ci job that does not need the candidate is refused"
broken v-needs-candidate-only r4 "R4 a ci job that does not need the build is refused"
broken v-arm-runner r4 "R4 a ci job on the arm runner is refused"
broken v-one-chip r4 "R4 a ci job for one chip only is refused"
broken v-env-token r4 "R4 a ci job reading a secret is refused"
broken c-no-grype-install d3 "D3 no grype install is refused"
broken c-tag-branch d3 "D3 a push that is not the version's tag is refused"
broken c-witness d3 "D3 witness in the candidate is refused"
broken c-download-tag-pin c7 "D3 download-artifact at a tag is refused"
broken c-download-other-sha c7 "D3 download-artifact at another commit is refused"
broken c-new-action c7 "D3 an action that is not on the list is refused"
broken scan-file d4 "D4 a scan.yml that still exists is refused"
broken scan-named d4 "D4 a workflow that calls scan.yml is refused"
broken release-neg-back d4 "D4 release.yml with the !v*-g* tag pattern back is refused"
broken release-neg-first d4 "D4 a negative pattern before v*.*.* is refused"
broken release-other-neg d4 "D4 another negative pattern is refused"
broken release-wide d4 "D4 a tag pattern wider than v*.*.* is refused"
broken b-not-exec d6 "D6 a build.sh that is not executable is refused"
broken b-no-shebang d6 "D6 a build.sh without the env bash shebang is refused"
broken b-sh d6 "D6 a build.sh with a sh shebang is refused"
broken b-no-strict d6 "D6 a build.sh without set -euo pipefail is refused"
broken b-witness d6 "D6 a build.sh that mentions witness is refused"
broken b-version-file d6 "D6 a build.sh that reads the VERSION file is refused"
broken b-describe d6 "D6 a build.sh that reads git describe is refused"
broken b-refusal-1 d6 "D6 a refusal outside GitHub Actions that exits 1 is refused"
broken b-refusal-text d6 "D6 a refusal that does not say outside GitHub Actions is refused"
broken b-no-gate d6 "D6 a build.sh that runs outside GitHub Actions is refused"
broken b-no-argcheck d6 "D6 a build.sh that takes two arguments is refused"
broken b-bad-arg-ok d6 "D6 a build.sh that accepts another argument is refused"
for k in "missing:the step missing" "before-scan:the step before the scan steps" "after-copy:the step after the push (copy) step" "in-build:the step in the build job instead of the candidate" \
         "if:an if condition on the step" "continue:continue-on-error on the step" "other-images:--images another directory" "no-digests:no --digests" "no-out:no --out" \
         "echo:the script replaced by echo" "soft:the script followed by || true" "twice:the step twice" "curl:a curl download in the step" "token:the job token written into the script" \
         "uses-before:an action added right before the step" "install-before:an install step added right before the step"; do
  broken "ems-${k%%:*}" d7 "REQ-REL-004-AC11 ${k#*:} is refused"
done
broken policy-integration c10 "C10 a wrong integration_id is refused"
broken policy-scope c10 "C10 a wrong scope is refused"
# the evaluator is judged on a condition it understands but that is wrong, and on one it does not understand
d="$work/ev"; rm -rf "$d"; cp -R "$work/good" "$d"; python3 -I "$work/ciw.py" mut if-wrong-op "$d"
refuse c3 "$d" "C3 the evaluator reports which payload would wrongly run or be skipped"

# ---- the real repository ----------------------------------------------------------------------------------------------------------
for c in $ALL; do pass_ "$c" "$root" "real repository: check $c"; done

echo "ci-workflow: $pass passed, $failn failed"
[ "$failn" = 0 ]
