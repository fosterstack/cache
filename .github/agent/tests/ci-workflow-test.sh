#!/usr/bin/env bash
# proves: REQ-REL-004-AC11
# What is left: this suite RUNS three steps of ci.yml, and nothing else (it no longer checks the shape of the workflow):
#  - the candidate's OSV-Scanner step, against a stand-in osv-scanner and the real bin/check-osv-vex.py (every tar and both go.mod files scanned, VEX-excepted findings pass, uncovered ones, scanner errors and empty scans fail);
#  - the candidate's tag step, against a stand-in `gh` (created, already there at the run's commit or another, refused with the branch moved or not moved or unreadable);
#  - the ci verdict job's script, for every build/candidate/branch result, and the concurrency group and cancel expression, evaluated for each kind of branch (a push to develop, main, release/* or hotfix/* never loses its run).
# It also runs .github/scripts/build.sh's refusals, and checks that the candidate's bin/check-fips.sh step sits right after both scanners and right before the push, unchanged (REQ-REL-004-AC11).
# Needs bash and python3 with PyYAML.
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

def fail(m): print(m); sys.exit(1)
# R4: (needs.build.result, needs.candidate.result, branch, the check is green). On main the candidate never runs, so skipped is its good answer; anywhere else skipped, failure and cancelled are red.
VERDICTS = [("success", "success", "feature/x", True), ("success", "success", "develop", True), ("success", "success", "dependabot/x", True), ("success", "success", "release/v0.4", True), ("success", "success", "hotfix/x", True),
            ("success", "skipped", "main", True),
            ("success", "skipped", "feature/x", False), ("success", "skipped", "develop", False), ("success", "failure", "feature/x", False), ("success", "cancelled", "feature/x", False),
            ("failure", "success", "feature/x", False), ("cancelled", "success", "feature/x", False), ("skipped", "success", "feature/x", False), ("failure", "skipped", "feature/x", False),
            ("failure", "skipped", "main", False), ("cancelled", "skipped", "main", False), ("skipped", "skipped", "main", False), ("success", "failure", "main", False), ("success", "cancelled", "main", False)]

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
    return yaml.safe_load(open(p).read())
def job(d, name):
    j = d.get("jobs") or {}
    if name not in j: fail("no job with the id " + name)
    return j[name]
def find(steps, pred, what):
    for i, s in enumerate(steps):
        if pred(s): return i
    fail("no step " + what)
def run_of(s): return str(s.get("run", ""))
def uses_of(s): return str(s.get("uses", ""))
def step_run(*needles): return lambda s: bool(run_of(s)) and all(n in run_of(s) for n in needles)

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

def check(name, base):
    d = load(base)
    if name == "c9":  # R3: the group and the cancel expression are EVALUATED for each kind of ref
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
    elif name == "r4":  # R4: the ci job's verdict script is RUN, for each (build, candidate, branch); its env is filled the way Actions fills it
        j = job(d, "ci"); s = j["steps"][0]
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
    elif name == "d3":  # R5 and R6: the OSV-Scanner step and the tag step of the candidate are run
        c = job(d, "candidate"); steps = c.get("steps") or []
        osv = find(steps, step_run("osv-scanner scan", "--archive", "tools/requirements/go.mod"), "running osv-scanner scan (image, with --archive) over the image tars and (source) over both go.mod files")
        osv_behaviour(steps[osv], c)
        tag = find(steps, lambda s: "gh api" in run_of(s) and re.search(r"repos/\$\{?GITHUB_REPOSITORY\}?/git/refs", run_of(s)), "running `gh api` against repos/$GITHUB_REPOSITORY/git/refs (the tag)")
        tag_behaviour(steps[tag], c)
    elif name == "d7":  # REQ-REL-004-AC11: the candidate's step that runs bin/check-fips.sh on the run's own images
        c = job(d, "candidate"); steps = c.get("steps") or []
        hit = [i for i, s_ in enumerate(steps) if "check-fips.sh" in run_of(s_) or "check-fips" in uses_of(s_)]
        if len(hit) != 1: fail("%d candidate steps run bin/check-fips.sh, want exactly one" % len(hit))
        e = hit[0]; es = steps[e]; er = run_of(es)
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
    elif name == "d6":  # .github/scripts/build.sh refuses to run outside Actions, and any argument but apk or image
        sd = base + "/.github/scripts"; b = sd + "/build.sh"
        if not os.path.exists(b): fail("no .github/scripts/build.sh")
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

if __name__ == "__main__": check(sys.argv[2], sys.argv[3])
PY
chk() { python3 -I "$work/ciw.py" chk "$@" 2>&1 | head -c 300; return "${PIPESTATUS[0]}"; }
for c in c9 r4 d3 d6 d7; do
  if out=$(chk "$c" "$root"); then ok "real repository: check $c"; else bad "real repository: check $c -> $out"; fi
done

echo "ci-workflow: $pass passed, $failn failed"
[ "$failn" = 0 ]
