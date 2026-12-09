#!/usr/bin/env bash
# Runs steps and scripts of ci.yml and build.sh against stand-ins, instead of reading the workflow's text: the
# concurrency expressions, the candidate's OSV and tag steps, build.sh's refusals, the two
# test stages (which packages each runs, with which profile) and the two coverage gates.
# It exists because a workflow that merely looks right can still lose a run, miss a package or pass a red gate.
# Needs bash and python3 with PyYAML.
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
export CIW_ROOT="$root"   # the OSV-Scanner step is run against the real bin/check-osv-vex.py
work=$(mktemp -d -t ci-workflow.XXXXXX)
trap '[ -d "$work" ] && rm -rf -- "$work"' EXIT
pass=0; failn=0
ok()  { pass=$((pass + 1)); echo "ok   $1"; }
bad() { failn=$((failn + 1)); echo "FAIL $1"; }
python3 -c 'import yaml' 2> /dev/null || {
  echo "FAIL python3 needs PyYAML (install the python3-yaml package)"
  echo "ci-workflow: 0 passed, 1 failed"; exit 1
}

cat > "$work/ciw.py" <<'PY'
import json, os, re, shutil, subprocess, sys, tempfile, yaml

def fail(m): print(m); sys.exit(1)

# the VEX the OSV step is run against: busybox@1.37.0 CVE-2025-60876 excepted on every image;
# libfips@1.0 CVE-2025-11111 excepted on the fips arm64 child alone
_VEX_OCI = "pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache"
def _vex_st(cve, product, sub):
    return {"vulnerability": {"@id": "https://nvd.nist.gov/vuln/detail/" + cve, "name": cve},
            "timestamp": "2026-09-20T09:00:00-04:00",
            "products": [{"@id": product, "subcomponents": [{"@id": sub}]}], "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path", "impact_statement": "test"}
OSV_VEX = {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://fosterstack.com/vex/cache/openvex",
           "author": "FosterStack LLC", "role": "vendor", "timestamp": "2026-09-20T09:00:00-04:00", "version": 1,
           "statements": [_vex_st("CVE-2025-60876", _VEX_OCI, "pkg:generic/busybox@1.37.0"),
                          _vex_st("CVE-2025-11111", _VEX_OCI + "&variant=fips&arch=arm64",
                                  "pkg:generic/libfips@1.0")]}
def _osv_pkgs(*vulns):
    return json.dumps([{"package": {"name": n, "version": v, "ecosystem": "Debian:12"},
                        "vulnerabilities": [{"id": i}]} for n, v, i in vulns])
OSV_COVERED = ("busybox", "1.37.0", "CVE-2025-60876")
OSV_UNCOVERED = ("libssl3", "3.0.0", "CVE-2025-99999")
OSV_SCOPED = ("libfips", "1.0", "CVE-2025-11111")

OSV_STUB = """#!/bin/bash
echo "$*" >> "$OSV_LOG"
a="$*"
pkgs='[{"package": {"name": "zlib", "version": "1.3", "ecosystem": "Debian:12"}}]'
rc=0
hit=0
if [ "${OSV_MATCH:-}" = "@rootmod" ]; then
  [[ "$a" == *source* && "$a" == *go.mod* && "$a" != *requirements* ]] && hit=1
elif [ -n "${OSV_MATCH:-}" ] && [[ "$a" == *"$OSV_MATCH"* ]]; then hit=1; fi
if [ "$hit" = 1 ]; then
  rc=${OSV_RC:-0}
  if [ "${OSV_REPORT:-}" = zero ]; then echo '{"results": []}'; exit "$rc"; fi
  [ -z "${OSV_REPORT:-}" ] || pkgs="$OSV_REPORT"
fi
if [ -n "${OSV_EMPTYMOD:-}" ] && [[ "$a" == *go.mod* ]]; then
  # one result per go.mod named: the chosen module's inventory is empty, the others' are not
  out=""
  for p in "$@"; do
    case "$p" in
      *go.mod) k=$pkgs; [ "$p" != "$OSV_EMPTYMOD" ] || k='[]'
        out="$out${out:+, }"'{"source": {"path": "'$p'"}, "packages": '$k'}';;
    esac
  done
  echo "{\\"results\\": [$out]}"; exit 0
fi
echo "{\\"results\\": [{\\"source\\": {\\"path\\": \\"x\\"}, \\"packages\\": $pkgs}]}"
exit "$rc"
"""

def _m(match, rc=None, report=None):
    d = {"OSV_MATCH": match}
    if rc is not None: d["OSV_RC"] = rc
    if report is not None: d["OSV_REPORT"] = report
    return d

# the OSV step's tarballs and modules, named in the cases below
OSV_PA, OSV_FA, OSV_FR, OSV_PR = ("cand-production-amd64.tar", "cand-fips-amd64.tar", "cand-fips-arm64.tar",
                                  "cand-production-arm64.tar")
OSV_REQ = "tools/requirements/go.mod"
_U, _C, _S = _osv_pkgs(OSV_UNCOVERED), _osv_pkgs(OSV_COVERED), _osv_pkgs(OSV_SCOPED)
# (what the scanner reports, its environment, the step is green)
OSV_CASES = [
    ("an uncovered finding (exit 1) in the first image tar", _m(OSV_PA, "1", _U), False),
    ("an uncovered finding listed at exit 0 in the last image tar", _m(OSV_FR, "0", _U), False),
    ("an uncovered finding (exit 1) in tools/requirements/go.mod", _m(OSV_REQ, "1", _U), False),
    ("an uncovered finding listed at exit 0 in tools/requirements/go.mod", _m(OSV_REQ, "0", _U), False),
    ("a covered and an uncovered finding (exit 1) in one image tar",
     _m(OSV_FA, "1", _osv_pkgs(OSV_COVERED, OSV_UNCOVERED)), False),
    ("a finding the VEX excepts (exit 1) in an image tar", _m(OSV_PR, "1", _C), True),
    ("a finding the VEX excepts listed at exit 0 in an image tar", _m(OSV_FA, "0", _C), True),
    ("a finding the VEX excepts (exit 1) in tools/requirements/go.mod", _m(OSV_REQ, "1", _C), True),
    ("a finding the VEX excepts for fips on arm64 alone, in the fips arm64 tar", _m(OSV_FR, "1", _S), True),
    ("the fips-arm64-only finding in the fips amd64 tar (the platform must be passed)",
     _m(OSV_FA, "1", _S), False),
    ("the fips-arm64-only finding in the production arm64 tar (the variant must be passed)",
     _m(OSV_PR, "1", _S), False),
    ("exit 1 with no finding in the report", _m(OSV_PA, "1"), False),
    ("exit 2 (a scanner error) on an image, its report listing packages", _m(OSV_FA, "2"), False),
    ("exit 127 on an image", _m(OSV_PR, "127"), False),
    ("exit 128 (no packages found) on a go module", _m(OSV_REQ, "128", "zero"), False),
    ("a scan of zero packages in an image (exit 0)", _m(OSV_FA, None, "zero"), False),
    ("a scan of zero packages in a go module (exit 0)", _m(OSV_REQ, None, "zero"), False),
    ("an empty inventory for the root go.mod while tools/requirements/go.mod has packages "
     "(each module is counted on its own)", {"OSV_EMPTYMOD": "go.mod"}, False),
    ("an empty inventory for tools/requirements/go.mod while the root go.mod has packages "
     "(each module is counted on its own)", {"OSV_EMPTYMOD": OSV_REQ}, False)]

def osv_setup(base):   # the scratch tree the OSV step runs in; returns (tmp, repo, bindir, refs)
    tmp = base + "/t"; repo = base + "/repo"; bindir = base + "/bin"
    for d in (tmp + "/arc", repo + "/tools/requirements", repo + "/.vex", bindir, base + "/rt"):
        os.makedirs(d)
    os.symlink(os.path.join(os.environ["CIW_ROOT"], "bin"), repo + "/bin")   # the real check-osv-vex.py
    json.dump(OSV_VEX, open(repo + "/.vex/fosterstack-cache.openvex.json", "w"))
    refs = []
    for v in ("production", "fips"):
        for a in ("amd64", "arm64"):
            tag = "cand-%s-%s" % (v, a); refs.append("ghcr.io/fosterstack/cache:" + tag)
            open("%s/arc/%s.tar" % (tmp, tag), "w").close()
            open("%s/arc/%s.id" % (tmp, tag), "w").write("sha256:x\n")
    open(tmp + "/refs.txt", "w").write("\n".join(refs) + "\n")
    open(repo + "/go.mod", "w").write("module x\n")
    open(repo + "/tools/requirements/go.mod", "w").write("module y\n")
    open(base + "/summary", "w").close()
    stub = bindir + "/osv-scanner"
    open(stub, "w").write(OSV_STUB)
    os.chmod(stub, 0o755)
    return tmp, repo, bindir, refs

def osv_runner(base, step, cand, tmp, repo, bindir):   # go(extra, path) runs the step: (exit, scanner calls, output)
    text = run_of(step).replace("/tmp/", tmp + "/")
    def go(extra, path=None):
        log = base + "/log"; open(log, "w").close()
        env = {"PATH": path or (bindir + ":" + os.environ.get("PATH", "/usr/bin:/bin")), "HOME": base,
               "OSV_LOG": log, "GITHUB_STEP_SUMMARY": base + "/summary", "RUNNER_TEMP": base + "/rt",
               "GITHUB_ACTIONS": "true", "GITHUB_REF_NAME": "feature/x", "GITHUB_WORKSPACE": repo,
               "PYTHONDONTWRITEBYTECODE": "1"}
        for src in (cand, step):
            env.update({k: str(v) for k, v in (src.get("env") or {}).items() if "${{" not in str(v)})
        env.update(extra)
        r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", text], cwd=repo,
                           env=env, capture_output=True, text=True, timeout=120)
        lines = [l for l in open(log).read().splitlines() if l.strip()]
        return r.returncode, lines, r.stdout[-200:] + r.stderr[-200:]
    return go

def osv_behaviour(step, cand):
    """Run the OSV step with a VEX of two statements: every image tar and both go.mod files are scanned before the
    verdict; excepted findings pass; uncovered findings, scanner errors and empty scans fail."""
    base = tempfile.mkdtemp(prefix="ciw-osv.")
    try:
        tmp, repo, bindir, refs = osv_setup(base)
        go = osv_runner(base, step, cand, tmp, repo, bindir)
        rc, log, out = go({})
        if rc != 0: fail("the OSV-Scanner step fails on a clean scan (exit %d): %s" % (rc, out.strip()[:160]))
        for ref in refs:
            tag = ref.rsplit(":", 1)[1]
            if not any("image" in l and "--archive" in l and tag + ".tar" in l for l in log):
                fail("the OSV-Scanner step did not run `scan image --archive` on the tar of %s" % tag)
        if not any("source" in l and "tools/requirements/go.mod" in l for l in log):
            fail("the OSV-Scanner step did not scan tools/requirements/go.mod")
        if not any("source" in l and re.search(r"(?<!requirements/)go\.mod", l) for l in log):
            fail("the OSV-Scanner step did not scan the root go.mod")
        clean = sorted(set(log))
        cases = list(OSV_CASES)
        if any("source" in l and "go.mod" in l and "requirements" not in l for l in log):
            cases.insert(0, ("an uncovered finding (exit 1) in the root go.mod (alone in its command)",
                             _m("@rootmod", "1", _U), False))
        for what, extra, ok_ in cases:
            rc, log, out = go(extra)
            if ok_ and rc != 0:
                fail("the OSV-Scanner step fails with %s: a finding the published VEX excepts passes (exit %d): %s"
                     % (what, rc, out.strip()[:160]))
            if not ok_ and rc == 0:
                fail("the OSV-Scanner step passes with %s: an uncovered finding, a scanner error or an empty scan "
                     "is never a clean pass" % what)
            if sorted(set(log)) != clean:
                fail("with %s the OSV-Scanner step stopped early: it must scan every target before the verdict "
                     "(scanned %d of %d)" % (what, len(set(log)), len(clean)))
        if not shutil.which("osv-scanner", path="/usr/bin:/bin"):
            rc, log, out = go({}, path="/usr/bin:/bin")
            if rc == 0: fail("the OSV-Scanner step passes when osv-scanner is not installed")
    finally: shutil.rmtree(base, ignore_errors=True)

# the run's commit (GITHUB_SHA); the scratch repository's HEAD is another commit, as on a branch that moved on
TAG_SHA = "1234567890abcdef1234567890abcdef12345678"
TAG_VER = "0.4.0-gabcdef012345"
GH_STUB = """#!/bin/bash
[ -n "${GH_TOKEN:-}" ] || {
  echo "gh: To use GitHub CLI in a GitHub Actions workflow, set the GH_TOKEN environment variable." >&2; exit 4; }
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
    same|other)
      echo '{"message": "Reference already exists", "status": "422"}'
      echo "gh: Reference already exists (HTTP 422)" >&2; exit 1 ;;
    *)
      echo '{"message": "Resource not accessible by integration", "status": "403"}'
      echo "gh: Resource not accessible by integration (HTTP 403)" >&2; exit 1 ;;
  esac
fi
case "$path" in
  */git/ref/heads/*)
    case "$GH_MODE" in
      moved) sha=0000000000000000000000000000000000000002 ;;
      same|other|refused) sha=$GITHUB_SHA ;;
      *) echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;;
    esac ;;
  *)
    case "$GH_MODE" in
      same) sha=$GITHUB_SHA ;;
      other) sha=0000000000000000000000000000000000000001 ;;
      *) echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;;
    esac ;;
esac
obj='{"ref": "refs/tags/'$GH_VER'", "object": {"sha": "'$sha'", "type": "commit"}}'
case "$path" in *matching-refs*) obj="[$obj]" ;; esac
if [ -n "$jq" ]; then echo "$obj" | jq -r "$jq"; else echo "$obj"; fi
"""

def tag_runner(base, step, cand):   # go(mode) runs the tag step against the stand-in gh: (exit, gh calls, output)
    run = run_of(step)
    repo = base + "/repo"; bindir = base + "/bin"
    os.makedirs(repo + "/.github/scripts"); os.makedirs(bindir)
    open(repo + "/.github/scripts/version.sh", "w").write("#!/usr/bin/env bash\necho %s\n" % TAG_VER)
    subprocess.run(["git", "init", "-q", repo], check=True)
    subprocess.run(["git", "-c", "user.email=a@b.test", "-c", "user.name=ci", "commit", "-q", "--allow-empty",
                    "-m", "x"], cwd=repo, check=True)
    stub = bindir + "/gh"
    # the stand-in logs the whole command line; a wrapper keeps the arguments
    open(bindir + "/gh-real", "w").write(GH_STUB); os.chmod(bindir + "/gh-real", 0o755)
    open(stub, "w").write('#!/bin/bash\nARGS_ALL="$*" exec %s/gh-real "$@"\n' % bindir); os.chmod(stub, 0o755)
    def go(mode):
        log = base + "/log"; open(log, "w").close()
        env = {"PATH": bindir + ":" + os.environ.get("PATH", "/usr/bin:/bin"), "HOME": base, "GH_LOG": log,
               "GH_MODE": mode, "GH_VER": TAG_VER, "GITHUB_ACTIONS": "true",
               "GITHUB_REPOSITORY": "fosterstack/cache", "GITHUB_SHA": TAG_SHA,
               "GITHUB_REF_NAME": "feature/x", "GITHUB_WORKSPACE": repo}
        for k, v in list((cand.get("env") or {}).items()) + list((step.get("env") or {}).items()):
            env[k] = "test-token" if str(v).strip() == "${{ github.token }}" else str(v)
        r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", run], cwd=repo, env=env,
                           capture_output=True, text=True, timeout=60)
        return r.returncode, [l for l in open(log).read().splitlines() if l.strip()], (r.stdout + r.stderr)[-600:]
    return go

def tag_behaviour(step, cand):
    """Run the tag step against a stand-in `gh` in a scratch repository whose HEAD is not $GITHUB_SHA: a working POST
    passes; "already exists" passes only at the run's commit; another refusal passes only when the branch moved on."""
    base = tempfile.mkdtemp(prefix="ciw-tag.")
    try:
        go = tag_runner(base, step, cand)
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=base + "/repo", capture_output=True, text=True,
                              check=True).stdout.strip()
        rc, log, out = go("ok")
        if rc != 0: fail("the tag step fails when the POST works (exit %d): %s" % (rc, out.strip()[:160]))
        posts = [l for l in log if l.startswith("POST ")]
        if len(posts) != 1: fail("the tag step sent %d POST requests, want one: %s" % (len(posts), log))
        want = "repos/fosterstack/cache/git/refs"
        if posts[0].split(" ")[1] != want: fail("the tag POST went to %r, want %s" % (posts[0].split(" ")[1], want))
        if not re.search(r"refs/tags/%s(?![\w.-])" % re.escape(TAG_VER), posts[0]) or "refs/tags/v" in posts[0]:
            fail("the tag POST does not name refs/tags/%s (no leading v): %s" % (TAG_VER, posts[0]))
        if TAG_SHA not in posts[0]: fail("the tag POST does not send the run's sha $GITHUB_SHA: %s" % posts[0])
        if head in posts[0]: fail("the tag POST sends HEAD of the checkout, not the run's commit: %s" % posts[0])
        rc, log, out = go("same")
        if rc != 0:
            fail("the tag step fails when the ref already exists at the run's commit (exit %d): %s"
                 % (rc, out.strip()[:160]))
        rc, log, out = go("other")
        if rc == 0: fail("the tag step passes when the ref already exists at another commit")
        rc, log, out = go("refused")   # refused (403) and the branch tip is still the run's commit
        if rc == 0:
            fail("the tag step passes when the POST is refused for another reason (403) and the branch tip is "
                 "still $GITHUB_SHA")
        rc, log, out = go("unreadable")   # refused (403) and the tip cannot be read
        if rc == 0: fail("the tag step passes when the POST is refused (403) and the branch tip cannot be read")
        rc, log, out = go("moved")   # refused (403) and the branch moved past the run's commit: superseded
        if rc != 0:
            fail("the tag step fails when the POST is refused (403) and the branch tip is no longer $GITHUB_SHA "
                 "(exit %d): %s" % (rc, out.strip()[:160]))
        if not any(l.startswith("GET repos/fosterstack/cache/git/ref/heads/feature/x ") for l in log):
            fail("the tag step did not read the tip of the branch (repos/<repo>/git/ref/heads/$GITHUB_REF_NAME): %s"
                 % log)
        if "::notice::" not in out or TAG_VER not in out or TAG_SHA not in out or "not accessible" not in out:
            fail("the tag step's notice does not name the tag, the commit and the refusal: %s" % out.strip())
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
def step_run(*needles): return lambda s: bool(run_of(s)) and all(n in run_of(s) for n in needles)

REFS = [("develop", True), ("main", True), ("release/v0.4", True), ("hotfix/x", True), ("feature/x", False),
        ("bugfix/x", False), ("dependabot/x", False)]
def gh_eval(expr, ctx):
    """GitHub's expression subset the concurrency block needs: github.ref, github.ref_name, github.run_id, string
    literals, startsWith, && || ! == != and parentheses (&& and || give the operand, as GitHub's do)."""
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
    return eval("".join(py), {"__builtins__": {}},
                {"startsWith": lambda a, b: str(a).lower().startswith(str(b).lower())})
def render(s, ctx): return re.sub(r"\$\{\{(.*?)\}\}", lambda m: str(gh_eval(m.group(1), ctx)), str(s))
def gh_bool(v, ctx):
    if isinstance(v, bool): return v
    r = str(gh_eval(unwrap(v), ctx)) if "${{" in str(v) else str(v)
    if r.lower() in ("true", "false"): return r.lower() == "true"
    raise ValueError("cancel-in-progress is %r, not a boolean" % r)

def check_c9(d, base):   # the group and the cancel expression are EVALUATED for each kind of ref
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
            if c1 or c2_:
                fail("a push to %s would cancel the older run (cancel-in-progress is %r): its run would be lost"
                     % (ref, c1))
            if g1 == g2:
                fail("two pushes to %s share the group %r: the newer would queue behind or replace the older run, "
                     "which is lost" % (ref, g1))
        else:
            if not (c1 and c2_): fail("a push to %s does not cancel the older run of its ref" % ref)
            if g1 != g2:
                fail("two pushes to %s get the groups %r and %r: the older run is never cancelled" % (ref, g1, g2))
    if at("feature/x", 1)[0] == at("feature/y", 1)[0]:
        fail("two feature branches share one group: one cancels the other's run")
    if at("feature/x", 1)[0] == at("bugfix/x", 1)[0]: fail("a feature and a bugfix branch share one group")

def check_d3(d, base):   # the OSV-Scanner step and the tag step of the candidate are run
    c = job(d, "candidate"); steps = c.get("steps") or []
    osv = find(steps, step_run("osv-scanner scan", "--archive", "tools/requirements/go.mod"),
               "running osv-scanner scan (image, with --archive) over the image tars and (source) over both "
               "go.mod files")
    osv_behaviour(steps[osv], c)
    tag = find(steps, lambda s: "gh api" in run_of(s) and re.search(r"repos/\$\{?GITHUB_REPOSITORY\}?/git/refs",
               run_of(s)), "running `gh api` against repos/$GITHUB_REPOSITORY/git/refs (the tag)")
    tag_behaviour(steps[tag], c)

def check_d6(d, base):   # .github/scripts/build.sh refuses to run outside Actions, and any argument but apk or image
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
            r = subprocess.run(["bash", ".github/scripts/build.sh"] + args, cwd=scratch, env=env,
                               capture_output=True, text=True, timeout=60)
            return r.returncode, r.stdout + r.stderr
        for args, actions, want in (([], True, "usage"), (["apk", "image"], True, "usage"),
                                    (["apk"], False, "outside GitHub Actions"),
                                    (["image"], False, "outside GitHub Actions")):
            rc, out = run(args, actions)
            where = "set" if actions else "unset"
            if rc != 2: fail("build.sh %s (GITHUB_ACTIONS %s) exits %d, want 2" % (" ".join(args), where, rc))
            if want not in out:
                fail("build.sh %s (GITHUB_ACTIONS %s) did not say %r: %s" % (" ".join(args), where, want,
                                                                           out.strip()[:100]))
        rc, out = run(["nonsense"], False)
        if rc != 2: fail("build.sh nonsense exits %d, want 2" % rc)
        # inside Actions an unknown argument is refused before any version or tag work (one commit, no tag)
        subprocess.run(["git", "-c", "user.email=a@b.test", "-c", "user.name=ci", "commit", "-q", "--allow-empty",
                        "-m", "x"], cwd=scratch, check=True)
        rc, out = run(["nonsense"], True)
        if rc != 2 or "usage" not in out.lower():
            fail("build.sh nonsense inside GitHub Actions exits %d (%s), want 2 with a usage line"
                 % (rc, out.strip()[:80]))
        tags = subprocess.run(["git", "tag", "--list"], cwd=scratch, capture_output=True, text=True).stdout.strip()
        if tags: fail("a refused build.sh touched tags: %s" % tags)
    finally: shutil.rmtree(scratch, ignore_errors=True)

# a stand-in `go`: `list` goes to the real go (plus one package that does not exist yet, for `list ./...`, to show a
# package added later lands in the unit stage); `test` records its arguments and succeeds
GO_STUB = """#!/bin/bash
args=("$@")
[ "${args[0]:-}" != -C ] || args=("${args[@]:2}")
case "${args[0]:-}" in
  list)
    "$REAL_GO" "$@"
    if [ "$*" = "list ./..." ]; then echo "$NEW_PKG"; fi ;;
  test) echo "$*" >> "$GO_LOG" ;;
  *) "$REAL_GO" "$@" ;;
esac
"""
def bash_of(step):   # the shell Actions gives a step: bash -e, or with pipefail when the step asks for bash
    if step.get("shell") == "bash": return ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c"]
    return ["bash", "--noprofile", "--norc", "-e", "-c"]
def step_env(base, d, job_, step, scratch, extra):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": scratch, "GITHUB_ACTIONS": "true",
           "GITHUB_WORKSPACE": base, "RUNNER_TEMP": scratch}
    for src in (d, job_, step):
        env.update({k: str(v) for k, v in (src.get("env") or {}).items() if "${{" not in str(v)})
    env.update(extra)
    return env
def prod_pkgs(modpath, args):   # the package arguments of a recorded `go test` call, as ./path
    out = []
    for a in args:
        if a.startswith("-") or a == "test": continue
        out.append("." if a == modpath else "./" + a[len(modpath) + 1:] if a.startswith(modpath + "/") else a)
    return out

def run_stages(d, base, scratch, real_go, newpkg):   # every coverprofile step runs under the stand-in go: its calls
    j = job(d, "ci"); log = scratch + "/calls"; open(log, "w").close()
    # every step that writes a coverprofile runs (the tools/requirements run may be a step of its own)
    for s in j.get("steps") or []:
        if "-coverprofile=/tmp/" not in run_of(s): continue
        env = step_env(base, d, j, s, scratch, {"PATH": scratch + "/bin:" + os.environ.get("PATH", ""),
                       "REAL_GO": real_go, "GO_LOG": log, "NEW_PKG": newpkg})
        r = subprocess.run(bash_of(s) + [run_of(s).replace("/tmp/", scratch + "/")], cwd=base, env=env,
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            fail("the step %r fails under a stand-in go that accepts every test: %s"
                 % (s.get("name"), (r.stdout + r.stderr).strip()[-160:]))
    return [l.split() for l in open(log).read().splitlines() if l.strip()]

def check_stages(d, base):   # the two test stages are RUN under a stand-in go: which packages, which profile
    steps = job(d, "ci").get("steps") or []
    find(steps, step_run("-coverprofile=/tmp/unit.out"), "holding -coverprofile=/tmp/unit.out (the unit test step)")
    find(steps, step_run("-coverprofile=/tmp/integration.out"),
         "holding -coverprofile=/tmp/integration.out (the integration test step)")
    real_go = shutil.which("go")
    if not real_go: fail("no go in PATH")
    mod = subprocess.run([real_go, "list", "-m"], cwd=base, capture_output=True, text=True).stdout.strip()
    listed = subprocess.run([real_go, "list", "./..."], cwd=base, capture_output=True, text=True,
                            check=True).stdout.split()
    scratch = tempfile.mkdtemp(prefix="ciw-stages.")
    try:
        os.makedirs(scratch + "/bin")
        open(scratch + "/bin/go", "w").write(GO_STUB); os.chmod(scratch + "/bin/go", 0o755)
        newpkg = mod + "/internal/zznewpackage"
        calls = run_stages(d, base, scratch, real_go, newpkg)
        want_all = sorted(prod_pkgs(mod, listed + [newpkg]))
        req = [c for c in calls if c[:2] == ["-C", "tools/requirements"]]
        unit = [c for c in calls if any("unit.out" in a for a in c)]
        inte = [c for c in calls if any("integration.out" in a for a in c)]
        if len(unit) != 1 or len(inte) != 1:
            fail("the stages ran %d unit and %d integration go test commands, want one each" % (len(unit), len(inte)))
        if len(req) != 1:
            fail("tools/requirements was tested by %d `go -C tools/requirements test` calls, want 1" % len(req))
        u, i, q = unit[0], inte[0], req[0]
        if sorted(prod_pkgs(mod, i)) != ["./cmd/fscache", "./internal/server"]:
            fail("the integration stage tests %s, want exactly ./internal/server ./cmd/fscache"
                 % " ".join(prod_pkgs(mod, i)))
        up, ip = prod_pkgs(mod, u), prod_pkgs(mod, i)
        if set(up) & set(ip): fail("packages in both stages: %s" % sorted(set(up) & set(ip)))
        if len(up) != len(set(up)) or len(ip) != len(set(ip)): fail("a package is named twice in one stage")
        if sorted(up + ip) != want_all:
            fail("the two stages do not cover `go list ./...` exactly: missing %s, extra %s"
                 % (sorted(set(want_all) - set(up + ip)), sorted(set(up + ip) - set(want_all))))
        for name, c, prof in (("unit", u, "unit.out"), ("integration", i, "integration.out")):
            if "-race" not in c: fail("the %s stage runs without -race: %s" % (name, " ".join(c)))
            if "-coverprofile=%s/%s" % (scratch, prof) not in c:
                fail("the %s stage does not write /tmp/%s: %s" % (name, prof, " ".join(c)))
            if any(a.startswith("-coverpkg") for a in c):
                fail("the %s stage uses -coverpkg: a profile is its own packages only" % name)
        if "-coverprofile=%s/req.out" % scratch not in q: fail("tools/requirements does not write /tmp/req.out")
    finally: shutil.rmtree(scratch, ignore_errors=True)

# synthetic Go cover profiles; the statement counts differ so a report names the profile it came from
PROFILES = {"unit": (2, 3), "req": (7, 4), "integration": (13, 6)}   # (covered statements, uncovered when bad)
def profile(name, is_good):
    cov, unc = PROFILES[name]
    p = "mode: atomic\nexample.test/%s/a.go:1.1,3.2 %d 1\n" % (name, cov)
    return p if is_good else p + "example.test/%s/b.go:5.1,7.2 %d 0\n" % (name, unc)
def report(name, is_good):
    cov, unc = PROFILES[name]
    return "%d/%d statements covered" % (cov, cov + (0 if is_good else unc))

GATE_RUNS = {"unit coverage floor": ['bash bin/coverage-gate.sh /tmp/unit.out "unit tests, root module"',
                                     'bash bin/coverage-gate.sh /tmp/req.out "unit tests, tools/requirements module"'],
             "integration coverage floor": ['bash bin/coverage-gate.sh /tmp/integration.out "integration tests"']}
def check_gates(d, base):   # each coverage gate step is exactly its gate commands, RUN against synthetic profiles
    j = job(d, "ci"); steps = j.get("steps") or []
    idx = {n: find(steps, lambda s, n=n: s.get("name") == n, "named %r" % n) for n in GATE_RUNS}
    for n, want in GATE_RUNS.items():
        got = [l.strip() for l in run_of(steps[idx[n]]).strip().splitlines()]
        if got != want: fail("the step %r runs %r, want exactly %r" % (n, got, want))
    scratch = tempfile.mkdtemp(prefix="ciw-gates.")
    try:
        repo = scratch + "/repo"; os.makedirs(repo + "/.github/policy")
        os.symlink(base + "/bin", repo + "/bin")
        def run(step, state):   # state: {profile name: is_good}; the other profiles are bad files
            for n in PROFILES: open("%s/%s.out" % (scratch, n), "w").write(profile(n, state[n]))
            r = subprocess.run(bash_of(step) + [run_of(step).replace("/tmp/", scratch + "/")], cwd=repo,
                               env=step_env(base, d, j, step, scratch, {}), capture_output=True, text=True,
                               timeout=60)
            return r.returncode, r.stdout + r.stderr
        for name, owned in (("unit coverage floor", ("unit", "req")), ("integration coverage floor", ("integration",))):
            others = [n for n in PROFILES if n not in owned]
            for bits in range(2 ** len(owned)):
                good = {n: bool(bits >> k & 1) for k, n in enumerate(owned)}
                for other_good in (True, False):
                    state = dict(good, **{n: other_good for n in others})
                    rc, out = run(steps[idx[name]], state)
                    desc = "%s with %s, other stage %s" % (name, good, "good" if other_good else "bad")
                    if (rc == 0) != all(good.values()):
                        fail("the %s: exit %d, want %s" % (desc, rc, "green" if all(good.values()) else "red"))
                    ran = []
                    for n in owned:   # the step stops at the first gate that fails: later gates do not run
                        ran.append(n)
                        if not good[n]: break
                    for n in ran:
                        if report(n, good[n]) not in out:
                            fail("the %s: the report of %s (%s) is not printed" % (desc, n, report(n, good[n])))
                    for n in others:
                        if report(n, True) in out or report(n, False) in out:
                            fail("the %s: the gate read the other stage's profile %s" % (desc, n))
    finally: shutil.rmtree(scratch, ignore_errors=True)

def check_uploads(d, base):   # every upload-artifact step sets overwrite: true, so a re-run of a leg can upload again
    n = 0
    for jn, j in (d.get("jobs") or {}).items():
        for s in j.get("steps") or []:
            if not str(s.get("uses", "")).startswith("actions/upload-artifact@"): continue
            n += 1
            if (s.get("with") or {}).get("overwrite") is not True:
                fail("the upload-artifact step %r of job %s lacks overwrite: true (a re-run fails on the name "
                     "its first attempt uploaded)" % (s.get("name"), jn))
    if n != 2: fail("ci.yml has %d upload-artifact steps, want the two (coverage-profiles and apk)" % n)

def check_r3(d, base):   # candidate's needs: ci already skips it when ci is skipped
    c, ci = job(d, "candidate"), job(d, "ci")
    if "join(github.event.commits" in str(c.get("if", "")): fail("candidate's if repeats the join(...) test of job ci")
    if "github.ref_name != 'main'" not in str(c.get("if", "")): fail("candidate's if lost github.ref_name != 'main'")
    if "join(github.event.commits.*.id, '') != ''" not in str(ci.get("if", "")):
        fail("job ci lost its join(github.event.commits.*.id, '') != '' test")

def repo_files(base):
    for dp, dn, fn in os.walk(base):
        dn[:] = [x for x in dn if x not in ("vendor", ".git")]
        for f in fn: yield os.path.join(dp, f)

def check_r1_files(d, base):   # the coverage ceiling file is gone and nothing names it
    name = "coverage" + ".json"
    if os.path.exists(base + "/.github/policy/" + name): fail(".github/policy/%s still exists" % name)
    named = [os.path.relpath(f, base) for f in repo_files(base)
             if name.encode() in open(f, "rb").read()]
    if named: fail("files still name %s: %s" % (name, named))

def check_r2_summary(d, base):   # no step of the four workflows, and not bin/grype-scan.sh, writes to the run summary
    for f in ("ci.yml", "promote.yml", "scorecard.yml", "wolfi-refresh.yml"):
        if "GITHUB_STEP_SUMMARY" in open(base + "/.github/workflows/" + f).read():
            fail("%s still names GITHUB_STEP_SUMMARY" % f)
    g = open(base + "/bin/grype-scan.sh").read()
    if "STEP_SUMMARY" in g: fail("bin/grype-scan.sh still names the step summary")
    if 'echo "grype ${label}: ${n} packages, ${f} finding(s)"\n' not in g:
        fail("bin/grype-scan.sh no longer prints `grype <label>: N packages, M finding(s)` to stdout")

def check_r2_tar(d, base):   # the tar step makes the tars and .id files and prints nothing
    c = job(d, "candidate")
    step = c["steps"][find(c["steps"], lambda s: s.get("name") == "make a tar of each image, per variant and chip",
                           "named `make a tar of each image, per variant and chip`")]
    if "cat /tmp/arc" in run_of(step): fail("the tar step still prints the image ids with cat /tmp/arc/*.id")
    scratch = tempfile.mkdtemp(prefix="ciw-tar.")
    try:
        os.makedirs(scratch + "/repo/bin")
        open(scratch + "/repo/bin/layout-archive.sh", "w").write(
            '#!/bin/bash\n: > "$3"\necho "sha256:$2 $4"\n')
        os.chmod(scratch + "/repo/bin/layout-archive.sh", 0o755)
        r = subprocess.run(bash_of(step) + [run_of(step).replace("/tmp/", scratch + "/")], cwd=scratch + "/repo",
                           env=step_env(base, c, c, step, scratch, {}), capture_output=True, text=True, timeout=60)
        if r.returncode != 0: fail("the tar step fails: %s" % (r.stdout + r.stderr)[-160:])
        if r.stdout.strip(): fail("the tar step prints to the log: %r" % r.stdout[-160:])
        for v in ("production", "fips"):
            for a in ("amd64", "arm64"):
                t = "%s/arc/cand-%s-%s" % (scratch, v, a)
                if not os.path.exists(t + ".tar"): fail("the tar step made no %s.tar" % os.path.basename(t))
                if not open(t + ".id").read().startswith("sha256:%s " % a):
                    fail("the .id file of %s is not the layout script's output" % os.path.basename(t))
    finally: shutil.rmtree(scratch, ignore_errors=True)

def check_r2_wolfi(d, base):   # the open-refresh message is a plain echo; number= still goes to GITHUB_OUTPUT
    w = yaml.safe_load(open(base + "/.github/workflows/wolfi-refresh.yml").read())
    steps = [s for j in w["jobs"].values() for s in j.get("steps") or []]
    step = steps[find(steps, lambda s: s.get("name") == "look for an open refresh pull request",
                      "named `look for an open refresh pull request`")]
    if "tee" in run_of(step): fail("the wolfi-refresh step still pipes its message through tee")
    scratch = tempfile.mkdtemp(prefix="ciw-wolfi.")
    try:
        os.makedirs(scratch + "/bin")
        open(scratch + "/bin/gh", "w").write('#!/bin/bash\necho "$GH_OUT"\n'); os.chmod(scratch + "/bin/gh", 0o755)
        for out, msg in (("#7 #9", "a refresh pull request is still open (#7 #9): nothing done"), ("", None)):
            open(scratch + "/out", "w").close()
            env = {"PATH": scratch + "/bin:" + os.environ.get("PATH", "/usr/bin:/bin"), "HOME": scratch,
                   "GH_OUT": out, "GITHUB_OUTPUT": scratch + "/out", "GITHUB_REPOSITORY": "fosterstack/cache",
                   "GH_TOKEN": "t"}
            r = subprocess.run(bash_of(step) + [run_of(step)], cwd=scratch, env=env, capture_output=True,
                               text=True, timeout=60)
            if r.returncode != 0: fail("the wolfi-refresh step fails (open=%r): %s" % (out, (r.stdout + r.stderr)[-160:]))
            if open(scratch + "/out").read() != "number=%s\n" % out: fail("the step's number= output changed")
            if r.stdout.strip() != (msg or ""):
                fail("the step printed %r for open=%r, want %r" % (r.stdout.strip(), out, msg))
    finally: shutil.rmtree(scratch, ignore_errors=True)

def check_r3_tripwire(d, base):   # the golang-jwt tripwire step and every word of it are gone from ci.yml
    text = open(base + "/.github/workflows/ci.yml").read()
    for w in ("golang-jwt", "CVE-2024-51744"):
        if w in text: fail("ci.yml still names %s" % w)

def check_r4_names(d, base):   # the job ids and names the required checks use stay
    if sorted(d["jobs"]) != ["candidate", "ci"]: fail("the jobs are %s, want candidate and ci" % sorted(d["jobs"]))
    if job(d, "ci").get("name") != "ci (${{ matrix.chip }})": fail("job ci lost its name `ci (<chip>)`")
    if job(d, "candidate").get("name") != "candidate": fail("job candidate lost its name")

CHECKS = {"c9": check_c9, "d3": check_d3, "d6": check_d6, "stages": check_stages,
          "gates": check_gates, "uploads": check_uploads,
          "r3": check_r3, "r1files": check_r1_files, "r2summary": check_r2_summary, "r2tar": check_r2_tar,
          "r2wolfi": check_r2_wolfi, "r3tripwire": check_r3_tripwire, "r4names": check_r4_names}
def check(name, base):
    if name not in CHECKS: fail("unknown check " + name)
    CHECKS[name](load(base), base)

if __name__ == "__main__": check(sys.argv[2], sys.argv[3])
PY
chk() { python3 -I "$work/ciw.py" chk "$@" 2>&1 | head -c 300; return "${PIPESTATUS[0]}"; }
for c in c9 d3 d6 stages gates uploads r3 r1files r2summary r2tar r2wolfi r3tripwire r4names; do
  if out=$(chk "$c" "$root"); then ok "real repository: check $c"; else bad "real repository: check $c -> $out"; fi
done

echo "ci-workflow: $pass passed, $failn failed"
[ "$failn" = 0 ]
