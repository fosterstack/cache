#!/usr/bin/env bash
# proves: REQ-REFRESH-001-AC45, REQ-REFRESH-001-AC51, REQ-PROMOTE-001-AC9
# Runs steps and scripts of ci.yml and build.sh against stand-ins, instead of reading the workflow's text: the
# concurrency expressions, the candidate's OSV and tag steps, build.sh's refusals, the two
# test stages (which packages each runs, with which profile), the two coverage gates and Promote's cleanup.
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
  [ "$GH_MODE" != ok ] || { echo '{"ref": "refs/tags/x"}'; exit 0; }
  echo "gh: $GH_ERR (HTTP 422)" >&2; exit 1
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
               "GH_MODE": mode, "GH_VER": TAG_VER, "GH_ERR": TAG_ERR, "GITHUB_ACTIONS": "true",
               "GITHUB_REPOSITORY": "fosterstack/cache", "GITHUB_SHA": TAG_SHA,
               "GITHUB_REF_NAME": "feature/x", "GITHUB_WORKSPACE": repo}
        for k, v in list((cand.get("env") or {}).items()) + list((step.get("env") or {}).items()):
            env[k] = "test-token" if str(v).strip() == "${{ github.token }}" else str(v)
        r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", run], cwd=repo, env=env,
                           capture_output=True, text=True, timeout=60)
        return r.returncode, [l for l in open(log).read().splitlines() if l.strip()], (r.stdout + r.stderr)[-600:]
    return go

TAG_ERR = "zz-refused-for-reasons-zz"   # the create's error text: no case depends on its wording
def tag_behaviour(step, cand):
    """Run the tag step against a stand-in `gh` in a scratch repository whose HEAD is not $GITHUB_SHA. Only a create is
    ever sent: a working create passes; a refused one passes when the tag is already at the run's commit, or when the
    tag is missing and the branch moved past the run's commit; any other refusal fails with the create's error text."""
    base = tempfile.mkdtemp(prefix="ciw-tag.")
    try:
        go = tag_runner(base, step, cand)
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=base + "/repo", capture_output=True, text=True,
                              check=True).stdout.strip()
        rc, log, out = go("ok")
        if rc != 0: fail("the tag step fails when the create works (exit %d): %s" % (rc, out.strip()[:160]))
        posts = [l for l in log if l.startswith("POST ")]
        if len(posts) != 1: fail("the tag step sent %d create requests, want one: %s" % (len(posts), log))
        want = "repos/fosterstack/cache/git/refs"
        if posts[0].split(" ")[1] != want: fail("the tag create went to %r, want %s" % (posts[0].split(" ")[1], want))
        if not re.search(r"refs/tags/%s(?![\w.-])" % re.escape(TAG_VER), posts[0]) or "refs/tags/v" in posts[0]:
            fail("the tag create does not name refs/tags/%s (no leading v): %s" % (TAG_VER, posts[0]))
        if TAG_SHA not in posts[0]: fail("the tag create does not send the run's sha $GITHUB_SHA: %s" % posts[0])
        if head in posts[0]: fail("the tag create sends HEAD of the checkout, not the run's commit: %s" % posts[0])
        for mode, want_ok, what in (
                ("same", True, "the create is refused and the tag exists at the run's commit"),
                ("other", False, "the create is refused, the tag exists at another commit and the branch tip is still "
                                 "$GITHUB_SHA"),
                ("refused", False, "the create is refused, the tag is missing and the branch tip is still $GITHUB_SHA"),
                ("unreadable", False, "the create is refused, the tag is missing and the branch tip cannot be read"),
                ("moved", True, "the create is refused, the tag is missing and the branch moved past $GITHUB_SHA")):
            rc, log, out = go(mode)
            if (rc == 0) != want_ok:
                fail("the tag step %s when %s (exit %d): %s"
                     % ("fails" if want_ok else "passes", what, rc, out.strip()[:160]))
            if any(not l.startswith(("GET ", "POST ")) for l in log):
                fail("with %s the tag step sent a request that is neither a read nor a create: %s" % (what, log))
            if sum(l.startswith("POST ") for l in log) != 1:
                fail("with %s the tag step did not send exactly one create: %s" % (what, log))
            if not want_ok and TAG_ERR not in out:
                fail("with %s the tag step does not print the create's error text: %s" % (what, out.strip()))
        rc, log, out = go("moved")
        if not any(l.startswith("GET repos/fosterstack/cache/git/ref/heads/feature/x ") for l in log):
            fail("the tag step did not read the tip of the branch (repos/<repo>/git/ref/heads/$GITHUB_REF_NAME): %s"
                 % log)
        if "::notice::" not in out or TAG_VER not in out or TAG_SHA not in out:
            fail("the tag step's notice does not name the tag and the commit: %s" % out.strip())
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
    """GitHub's expression subset the concurrency block and the step conditions need: github.*, matrix.*, string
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
        elif w.startswith(("github.", "matrix.")):
            k = w[len("github."):] if w.startswith("github.") else w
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
  test) echo "$*" >> "$GO_LOG"
    for a in "$@"; do case $a in -coverprofile=*) cp "$PROF_SRC/${a##*/}" "${a#-coverprofile=}" ;; esac; done ;;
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
    os.makedirs(scratch + "/src")
    for n in PROFILES: open("%s/src/%s.out" % (scratch, n), "w").write(profile(n, True))
    # every step that writes a coverprofile runs (the tools/requirements run may be a step of its own)
    for s in j.get("steps") or []:
        if "-coverprofile=/tmp/" not in run_of(s): continue
        env = step_env(base, d, j, s, scratch, {"PATH": scratch + "/bin:" + os.environ.get("PATH", ""),
                       "REAL_GO": real_go, "GO_LOG": log, "NEW_PKG": newpkg,
                       "PROF_SRC": scratch + "/src"})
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

GATES = {"unit": 'bash bin/coverage-gate.sh /tmp/unit.out "unit tests, root module"',
         "req": 'bash bin/coverage-gate.sh /tmp/req.out "unit tests, tools/requirements module"',
         "integration": 'bash bin/coverage-gate.sh /tmp/integration.out "integration tests"'}
def check_gates(d, base):   # each coverage gate is the last line of the step that writes its profile, RUN against profiles
    j = job(d, "ci"); steps = j.get("steps") or []
    for s_ in steps:
        if s_.get("name") in ("unit coverage floor", "integration coverage floor"):
            fail("the step %r is still a step of its own: its gate belongs in the step that writes the profile"
                 % s_.get("name"))
    idx = {n: find(steps, lambda s, n=n: "-coverprofile=/tmp/%s.out" % n in run_of(s),
                   "writing -coverprofile=/tmp/%s.out" % n) for n in GATES}
    if len({run_of(steps[i]) for i in idx.values()}) != len(GATES): fail("two profiles are written by one step")
    calls = [i for i, s_ in enumerate(steps) if "coverage-gate.sh" in run_of(s_)]
    if sorted(calls) != sorted(idx.values()):
        fail("coverage-gate.sh runs in steps %s, want exactly the three steps that write a profile %s"
             % (calls, sorted(idx.values())))
    for n, want in GATES.items():
        lines = [l.strip() for l in run_of(steps[idx[n]]).strip().splitlines()]
        if lines.count(want) != 1 or lines[-1] != want:
            fail("the step %r does not end with exactly one %r" % (steps[idx[n]].get("name"), want))
    real_go = shutil.which("go")
    if not real_go: fail("no go in PATH")
    scratch = tempfile.mkdtemp(prefix="ciw-gates.")
    try:
        os.makedirs(scratch + "/bin"); os.makedirs(scratch + "/src")
        open(scratch + "/bin/go", "w").write(GO_STUB); os.chmod(scratch + "/bin/go", 0o755)
        for n in GATES:
            for is_good in (True, False):
                step = steps[idx[n]]
                for m in PROFILES: open("%s/src/%s.out" % (scratch, m), "w").write(profile(m, m != n or is_good))
                env = step_env(base, d, j, step, scratch, {"PATH": scratch + "/bin:" + os.environ.get("PATH", ""),
                               "REAL_GO": real_go, "GO_LOG": scratch + "/calls", "PROF_SRC": scratch + "/src",
                               "NEW_PKG": "x"})
                open(scratch + "/calls", "w").close()
                r = subprocess.run(bash_of(step) + [run_of(step).replace("/tmp/", scratch + "/")], cwd=base, env=env,
                                   capture_output=True, text=True, timeout=120)
                out = r.stdout + r.stderr
                if (r.returncode == 0) != is_good:
                    fail("the step %r with a %s profile: exit %d, want %s"
                         % (step.get("name"), "good" if is_good else "bad", r.returncode,
                            "green" if is_good else "red"))
                if report(n, is_good) not in out:
                    fail("the step %r does not print the gate's report %s" % (step.get("name"), report(n, is_good)))
                for m in PROFILES:
                    if m != n and (report(m, True) in out or report(m, False) in out):
                        fail("the step %r read the profile of %s" % (step.get("name"), m))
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

def check_r3(d, base):   # the trigger job's if is the first commit of the push; candidate's needs: ci skips it with ci
    c, ci = job(d, "candidate"), job(d, "ci")
    if "commits" in str(c.get("if", "")): fail("candidate's if repeats the commits test of job ci")
    if "github.ref_name != 'main'" not in str(c.get("if", "")): fail("candidate's if lost github.ref_name != 'main'")
    if unwrap(ci.get("if", "")) != "github.event.commits[0]":
        fail("job ci's if is %r, want github.event.commits[0]" % ci.get("if"))

def check_r2_summary(d, base):   # no step of the four workflows, and not bin/grype-scan.sh, writes to the run summary
    for f in ("ci.yml", "promote.yml", "scorecard.yml", "wolfi-refresh.yml"):
        if "GITHUB_STEP_SUMMARY" in open(base + "/.github/workflows/" + f).read():
            fail("%s still names GITHUB_STEP_SUMMARY" % f)
    g = open(base + "/bin/grype-scan.sh").read()
    if "STEP_SUMMARY" in g: fail("bin/grype-scan.sh still names the step summary")

def check_release_summary(d, base):   # release.yml and the bin/ scripts it runs never write to the run summary
    t = open(base + "/.github/workflows/release.yml").read()
    if "GITHUB_STEP_SUMMARY" in t: fail("release.yml still names GITHUB_STEP_SUMMARY")
    words = [w.replace("'", "").replace('"', "").removeprefix("./") for w in t.split()]
    for n in sorted({w for w in words if w.startswith("bin/")}):
        if not os.path.exists(base + "/" + n): continue
        if "GITHUB_STEP_SUMMARY" in open(base + "/" + n).read(): fail("%s still names GITHUB_STEP_SUMMARY" % n)

def check_r2_tar(d, base):   # the tar step makes the tars and .id files and prints nothing
    c = job(d, "candidate")
    step = c["steps"][find(c["steps"], lambda s: s.get("name") == "make a tar of each image, per variant and chip",
                           "named `make a tar of each image, per variant and chip`")]
    if "cat /tmp/arc" in run_of(step): fail("the tar step still prints the image ids with cat /tmp/arc/*.id")
    scratch = tempfile.mkdtemp(prefix="ciw-tar.")
    try:
        os.makedirs(scratch + "/repo/bin")
        open(scratch + "/repo/bin/layout-archive.sh", "w").write(
            '#!/bin/bash\n: > "$3"\necho "sha256:$2"\n')
        os.chmod(scratch + "/repo/bin/layout-archive.sh", 0o755)
        r = subprocess.run(bash_of(step) + [run_of(step).replace("/tmp/", scratch + "/")], cwd=scratch + "/repo",
                           env=step_env(base, c, c, step, scratch, {}), capture_output=True, text=True, timeout=60)
        if r.returncode != 0: fail("the tar step fails: %s" % (r.stdout + r.stderr)[-160:])
        if r.stdout.strip(): fail("the tar step prints to the log: %r" % r.stdout[-160:])
        for v in ("production", "fips"):
            for a in ("amd64", "arm64"):
                t = "%s/arc/cand-%s-%s" % (scratch, v, a)
                if not os.path.exists(t + ".tar"): fail("the tar step made no %s.tar" % os.path.basename(t))
                if open(t + ".id").read() != "sha256:%s\n" % a:
                    fail("the .id file of %s is not the layout script's output" % os.path.basename(t))
    finally: shutil.rmtree(scratch, ignore_errors=True)

WOLFI_WF = "/.github/workflows/wolfi-refresh.yml"
WOLFI_GATE = "${{ steps.refresh.outputs.changed == 'true' }}"
WOLFI_STEPS = ["clone main", "skopeo is on the runner image", "use the Go that go.mod names", "log in to ghcr.io",
               "refresh the inputs", "get the token that pushes the branch and opens the pull request",
               "open the pull request into main"]
WOLFI_TOKEN = "steps.app-token.outputs.token"
STUB_LOG = '{ printf "%s\\x1f" "${0##*/}" "$@"; printf "\\x1e"; } >> "$LOG"\n'

def wolfi_text(base): return open(base + WOLFI_WF).read()
def wolfi_job(base): return yaml.safe_load(wolfi_text(base))["jobs"]["refresh"]
def wolfi_step(base, name):
    steps = wolfi_job(base)["steps"]
    return steps[find(steps, lambda s: s.get("name") == name, "named `%s`" % name)]

def check_wolfi_workflow(d, base):   # the shape of the workflow: triggers, permissions, step order and conditions
    text = wolfi_text(base); w = yaml.safe_load(text); j = w["jobs"]["refresh"]; steps = j["steps"]
    on = w.get(True, w.get("on"))
    if "workflow_dispatch" not in on or on["workflow_dispatch"] is not None:
        fail("workflow_dispatch is not written bare")
    if on.get("schedule") != [{"cron": "23 6 * * 1"}] or set(on) != {"schedule", "workflow_dispatch"}:
        fail("the triggers are not the Monday cron and workflow_dispatch: %s" % on)
    if w["permissions"] != {"contents": "read"}: fail("the workflow-level permissions are not contents: read")
    if w["concurrency"] != {"group": "wolfi-refresh"}: fail("the concurrency block is not just group: wolfi-refresh")
    if list(w["jobs"]) != ["refresh"] or "name" in j: fail("the job id is not refresh, or the job has a name")
    if j.get("environment") != "agent" or j.get("runs-on") != "ubuntu-latest": fail("environment or runs-on changed")
    if j.get("permissions") != {"contents": "read", "packages": "write", "pull-requests": "read"}:
        fail("the job's permissions changed: %s" % j.get("permissions"))
    if [s.get("name") for s in steps] != WOLFI_STEPS: fail("the step names are %s" % [s.get("name") for s in steps])
    if "actions/checkout" in text: fail("the workflow still uses actions/checkout")
    if "steps.open" in text or "id: open" in text or "number=" in text:
        fail("the open-pull-request step or its output is still there")
    clone, skopeo, go, login, refresh, mint, branch = steps
    if "uses" in clone or "if" in clone or "env" in clone: fail("the clone step is not a plain run step")
    if set(skopeo) != {"name", "run"} or run_of(skopeo).strip() != "command -v skopeo":
        fail("the skopeo step is not the plain `command -v skopeo` run step: %s" % skopeo)
    if go["uses"].split("@")[0] != "actions/setup-go" or "if" in go or set(go) != {"name", "uses", "with"}:
        fail("the setup-go step is not named, unconditional and made of name, uses and with alone")
    if go["with"] != {"go-version-file": "go.mod", "cache": False}: fail("setup-go with: %s" % go["with"])
    if "if" in login: fail("the login step has an if")
    if login.get("env") != {"REGISTRY_TOKEN": "${{ github.token }}"}:
        fail("the login step's env is not REGISTRY_TOKEN: github.token")
    login_command = 'skopeo login ghcr.io --username "$GITHUB_ACTOR" --password-stdin <<< "$REGISTRY_TOKEN"'
    if run_of(login).strip() != login_command:
        fail("the login script is not the one skopeo command: %r" % run_of(login))
    if "github.token" in run_of(login): fail("the token appears in the login script text")
    if refresh.get("id") != "refresh" or "if" in refresh: fail("refresh step: id must be refresh, no if")
    if '--repo-dir "$GITHUB_WORKSPACE"' not in run_of(refresh) or '--go-root "$(go env GOROOT)"' not in run_of(refresh):
        fail("refresh.sh lost --repo-dir or --go-root")
    last = [l for l in run_of(refresh).split("\n") if l.strip()][-1]
    if last != 'if [ -n "$(git status --porcelain)" ]; then echo changed=true >> "$GITHUB_OUTPUT"; fi':
        fail("the refresh step ends with %r" % last)
    if mint["uses"].split("@")[0] != "actions/create-github-app-token":
        fail("the token step is not create-github-app-token")
    if mint.get("id") != "app-token" or mint.get("if") != WOLFI_GATE:
        fail("the token step is not id app-token under the changed gate")
    if mint["with"] != {"app-id": "${{ secrets.AUDITOR_APP_ID }}",
                        "private-key": "${{ secrets.AUDITOR_APP_PRIVATE_KEY }}",
                        "repositories": "cache", "permission-contents": "write",
                        "permission-pull-requests": "write"}:
        fail("the token step's inputs changed: %s" % mint["with"])
    if branch.get("if") != WOLFI_GATE or branch.get("env") != {"GH_TOKEN": "${{ %s }}" % WOLFI_TOKEN}:
        fail("the branch step is not under the changed gate with GH_TOKEN as its only env")
    if text.count(WOLFI_TOKEN) != 1: fail("%s occurs %d times, want once" % (WOLFI_TOKEN, text.count(WOLFI_TOKEN)))
    if text.count("AUDITOR_APP") != 2 or "AUDITOR_APP" in str([s for s in steps if s is not mint]):
        fail("the AUDITOR_APP secrets occur outside the token step")
    for s in steps:
        if (WOLFI_TOKEN in str(s) or "app-token" in str(s) or "AUDITOR_APP" in str(s)) and s.get("if") != WOLFI_GATE:
            fail("step %r uses the App token without the changed gate" % s.get("name"))

def wolfi_stubs(scratch, **scripts):
    os.makedirs(scratch + "/bin")
    for n, body in scripts.items():
        path = scratch + "/bin/" + n
        open(path, "w").write("#!/bin/bash\n" + STUB_LOG + body)
        os.chmod(path, 0o755)
    return scratch + "/bin"

def wolfi_run(step, scratch, cwd, extra):   # runs the step as Actions does; returns (result, calls)
    env = {"PATH": scratch + "/bin:" + os.environ.get("PATH", "/usr/bin:/bin"), "HOME": scratch,
           "GITHUB_ACTIONS": "true", "GITHUB_WORKSPACE": cwd, "GITHUB_REPOSITORY": "fosterstack/cache",
           "RUNNER_TEMP": scratch, "GITHUB_OUTPUT": scratch + "/out", "LOG": scratch + "/log"}
    env.update(extra)
    open(scratch + "/out", "w").close(); open(scratch + "/log", "a").close()
    r = subprocess.run(bash_of(step) + [run_of(step)], cwd=cwd, env=env, capture_output=True, text=True, timeout=60)
    calls = [c.split("\x1f")[:-1] for c in open(scratch + "/log").read().split("\x1e") if c]
    return r, calls

OPEN_MSG = "a refresh pull request is still open: nothing done\n"
def pr(n, head, cross=False): return {"number": n, "headRefName": head, "isCrossRepository": cross}
OWN = "hotfix/wolfi-refresh-2026-12-08-010203"
GH_LIST_STUB = ('[ "${GH_TOKEN:-}" = "$WANT_TOKEN" ] || exit 9\n'
                '[ -z "${GH_FAIL:-}" ] || { echo "gh: HTTP 502" >&2; exit 1; }\n'
                'f=; p=; for a in "$@"; do [ "$p" = --jq ] && f=$a; p=$a; done\n'
                'printf "%s" "$GH_JSON" | jq -r "$f"\n')
WOLFI_OPEN_CASES = [   # (what, the open pull requests, gh fails, the step stops at the check)
    ("an open refresh pull request of this repository", [pr(7, OWN)], False, True),
    ("an own refresh pull request among a fork's and another branch's",
     [pr(3, OWN, True), pr(4, "feature/x"), pr(7, OWN)], False, True),
    ("a fork's pull request from a hotfix/wolfi-refresh- branch", [pr(3, OWN, True)], False, False),
    ("pull requests from other branches, the old feature/ name among them, one with the name in the middle",
     [pr(4, "feature/x"), pr(5, "feature/wolfi-refresh-x"), pr(6, "wolfi-refresh-x"),
      pr(8, "release/hotfix/wolfi-refresh-x")], False, False),
    ("no open pull request", [], False, False),
    ("a list that cannot be read", [], True, None)]

def check_wolfi_open(d, base):   # the open-pull-request check is the first thing the refresh step does
    step = wolfi_step(base, "refresh the inputs"); text = run_of(step)
    if step.get("env") != {"GH_TOKEN": "${{ github.token }}"}:
        fail("the refresh step's env is not GH_TOKEN: github.token")
    if "gh pr list" not in text: fail("the refresh step does not list the open pull requests")
    before = text.split("gh pr list")[0].split("\n")[:-1]
    if [l for l in before if l.strip() and not l.lstrip().startswith(("#", "set "))]:
        fail("a command runs before the open-pull-request check: %r" % before)
    for what, prs, gh_fail, stops in WOLFI_OPEN_CASES:
        for change in ((False, True) if stops is False else (False,)):
            scratch = tempfile.mkdtemp(prefix="ciw-wopen."); ws = scratch + "/ws"
            try:
                os.makedirs(ws + "/.github/scripts")
                wolfi_stubs(scratch, gh=GH_LIST_STUB, go='echo /goroot\n', git='exec %s "$@"\n' % shutil.which("git"))
                open(ws + "/.github/scripts/refresh.sh", "w").write(
                    "#!/bin/bash\n" + STUB_LOG + '[ -z "$MAKE_CHANGE" ] || echo x > "$GITHUB_WORKSPACE/new.txt"\n')
                os.chmod(ws + "/.github/scripts/refresh.sh", 0o755)
                subprocess.run("git init -q . && git add -A && git -c user.name=t -c user.email=t@t commit -qm x",
                               shell=True, cwd=ws, check=True)
                r, calls = wolfi_run(step, scratch, ws, {"GH_TOKEN": "run-token", "WANT_TOKEN": "run-token",
                                     "GH_JSON": json.dumps(prs), "GH_FAIL": "1" if gh_fail else "",
                                     "MAKE_CHANGE": "1" if change else ""})
                names = [c[0] for c in calls]; out = open(scratch + "/out").read()
                list_call = ["gh", "pr", "list", "--repo", "fosterstack/cache", "--state", "open", "--limit", "1000",
                             "--json", "headRefName,isCrossRepository", "--jq"]
                if not calls or calls[0][:12] != list_call:
                    fail("%s: the first call is not the pr list: %s" % (what, calls[:1]))
                if gh_fail:
                    if r.returncode == 0: fail("%s: the step succeeded" % what)
                    if "refresh.sh" in names or "changed" in out: fail("%s: the run went on after the failure" % what)
                elif stops:
                    if r.returncode != 0 or r.stdout != OPEN_MSG:
                        fail("%s: exit %d, printed %r" % (what, r.returncode, r.stdout))
                    if "refresh.sh" in names or "go" in names or "changed" in out:
                        fail("%s: refresh.sh ran or changed was written after the stop" % what)
                else:
                    if r.returncode != 0: fail("%s: the step fails: %s" % (what, (r.stdout + r.stderr)[-160:]))
                    refresh_call = ["refresh.sh", "--repo-dir", ws, "--go-root", "/goroot",
                                    "--summary", scratch + "/summary.md"]
                    if len(calls) < 3 or calls[1] != ["go", "env", "GOROOT"] or calls[2] != refresh_call:
                        fail("%s: refresh.sh was not run after the check as before: %s" % (what, calls[1:3]))
                    if out != ("changed=true\n" if change else ""): fail("%s: GITHUB_OUTPUT is %r" % (what, out))
            finally: shutil.rmtree(scratch, ignore_errors=True)

def check_wolfi_failed(d, base):   # a refresh that fails fails the job, so no pull request step runs
    step = wolfi_step(base, "refresh the inputs")
    scratch = tempfile.mkdtemp(prefix="ciw-wfail."); ws = scratch + "/ws"
    try:
        os.makedirs(ws + "/.github/scripts")
        wolfi_stubs(scratch, gh=GH_LIST_STUB, go='echo /goroot\n', git='echo " M build/locks/host-tools.lock"\n')
        open(ws + "/.github/scripts/refresh.sh", "w").write("#!/bin/bash\nexit 1\n")
        os.chmod(ws + "/.github/scripts/refresh.sh", 0o755)
        r, _ = wolfi_run(step, scratch, ws, {"GH_TOKEN": "t", "WANT_TOKEN": "t", "GH_JSON": "[]", "GH_FAIL": ""})
        if r.returncode == 0: fail("the step succeeded after refresh.sh failed")
        if open(scratch + "/out").read(): fail("GITHUB_OUTPUT was written after refresh.sh failed")
    finally: shutil.rmtree(scratch, ignore_errors=True)

def check_wolfi_clone(d, base):   # the first step takes main by a plain shallow clone, with no credential
    step = wolfi_step(base, "clone main"); text = run_of(step)
    if wolfi_job(base)["steps"][0].get("name") != "clone main": fail("the clone is not the first step")
    for w in ("token", "TOKEN", "extraheader", "credential", "Authorization"):
        if w in text: fail("the clone script names %r" % w)
    git = shutil.which("git")
    for ok_, name in ((True, "a repository with main and develop"), (False, "a repository that cannot be cloned")):
        scratch = tempfile.mkdtemp(prefix="ciw-wclone."); ws = scratch + "/ws"; bare = scratch + "/bare.git"
        try:
            os.makedirs(ws)
            run = lambda c, cwd: subprocess.run(c, shell=True, cwd=cwd, check=True, capture_output=True)
            if ok_:
                run("git init -q --bare -b main %s && git init -q -b main src" % bare, scratch)
                # each branch has a file the other lacks, so a clone of develop cannot pass for main
                run("git config user.name t && git config user.email t@t && echo 1 > main.txt && git add . "
                    "&& git commit -qm m1 && echo 2 > main.txt && git commit -qam m2 "
                    "&& git checkout -q --orphan develop && git rm -qrf . && echo d > dev.txt && git add . "
                    "&& git commit -qm d && git push -q %s main develop" % bare, scratch + "/src")
            wolfi_stubs(scratch, git='if [ "$1" = clone ]; then a=(); '
                        'for x in "$@"; do [ "$x" = "https://github.com/$GITHUB_REPOSITORY" ] && x=file://$BARE; '
                        'a+=("$x"); done; exec %s "${a[@]}"; fi\nexec %s "$@"\n' % (git, git))
            r, calls = wolfi_run(step, scratch, ws, {"BARE": bare})
            if calls[0] != ["git", "clone", "--depth", "1", "--branch", "main",
                            "https://github.com/fosterstack/cache", "."]:
                fail("%s: the clone call is %s" % (name, calls[:1]))
            if not ok_:
                if r.returncode == 0: fail("%s: a failed clone did not fail the step" % name)
                continue
            if r.returncode != 0: fail("%s: the clone step fails: %s" % (name, (r.stdout + r.stderr)[-160:]))
            q = lambda c: subprocess.run(c, shell=True, cwd=ws, capture_output=True, text=True).stdout.strip()
            if not os.path.exists(ws + "/main.txt") or os.path.exists(ws + "/dev.txt") \
                    or q("git rev-parse --abbrev-ref HEAD") != "main":
                fail("%s: the working tree is not main" % name)
            if q("git rev-list --count HEAD") != "1" or q("git rev-parse --is-shallow-repository") != "true":
                fail("%s: the clone is not shallow" % name)
        finally: shutil.rmtree(scratch, ignore_errors=True)

PARENT = "0123456789abcdef0123456789abcdef01234567"
APP_TOKEN = "app-token-value-9f3a"
BRANCH_STUBS = dict(
    gh='[ "${GH_TOKEN:-}" = "' + APP_TOKEN + '" ] || exit 9\ncase "$*" in\n'
       # VERSION as the branch is created: the bump must come first
       '  "api repos/fosterstack/cache/git/refs -f ref=refs/heads/"*) cp VERSION "$RUNNER_TEMP/version-at-refs"\n'
       '    [ -z "$FAIL_REFS" ] || exit 1;;\n'
       '  "api graphql --input "*) [ -z "$FAIL_GRAPHQL" ] || exit 1;;\n'
       '  "api -X DELETE repos/fosterstack/cache/git/refs/heads/hotfix/wolfi-refresh-"*) ;;\n'
       '  "pr create "*) [ -z "$FAIL_PR" ] || exit 1; echo https://github.com/fosterstack/cache/pull/9;;\n'
       '  *) exit 3;;\nesac\n',
    # ls-files and diff are git's own, on a work tree the refresh changed: VERSION is listed only if bumped;
    # ls-remote prints the tag lines the case wrote to $RUNNER_TEMP/tags, or fails as a network error would
    git='case "$1" in rev-parse) echo ' + PARENT + ';; ls-files) exec ' + shutil.which("git") + ' "$@";;\n'
        '  -c) [ "$2 $3" = "core.quotePath=false diff" ] || exit 3; exec ' + shutil.which("git") + ' "$@";;\n'
        '  ls-remote) [ -z "$FAIL_LS_REMOTE" ] || exit 128; cat "$RUNNER_TEMP/tags";; esac\n',
    python3='[ "$4" != commit-input ] || echo "{}" > "$7"\n')

def check_wolfi_branch(d, base):   # VERSION's patch bump when a release is needed, the branch, the signed commit and the pull request
    step = wolfi_step(base, "open the pull request into main"); text = run_of(step)
    for w in ("set -euo pipefail", "parent=$(git rev-parse HEAD)", "hotfix/wolfi-refresh-$(date -u +%Y-%m-%d-%H%M%S)",
              "bash bin/nothing-to-release.sh HEAD",
              "mapfile -t files < <(git ls-files --modified --others --exclude-standard)",
              'gh api "repos/$GITHUB_REPOSITORY/git/refs" -f ref="refs/heads/$branch" -f sha="$parent"',
              "trap 'gh api -X DELETE \"repos/$GITHUB_REPOSITORY/git/refs/heads/$branch\" > /dev/null' ERR",
              "gh api graphql --input", "python3 -I -B .github/scripts/refresh.py commit-input",
              'gh pr create --repo "$GITHUB_REPOSITORY" --base main --head "$branch"',
              '--body-file "$RUNNER_TEMP/summary.md"'):
        if w not in text: fail("the branch step lacks %r" % w)
    for w in ("gh auth", "git push", "set -x", "GH_TOKEN", "app-token", "base=", "ref=heads/"):
        if w in text: fail("the branch step has %r" % w)
    if any("echo" in l and "token" in l.lower() for l in text.split("\n")): fail("the branch step echoes the token")
    if text.index("trap '") < text.index('git/refs" -f ref='): fail("the trap is installed before the branch exists")
    commit_call = text.split("commit-input")[1].split("gh api graphql")[0]
    if '"$parent"' not in commit_call: fail("commit-input is not given $parent")
    def tag(t): return PARENT + "\trefs/tags/" + t + "\n"
    ALL = ["refs", "commit", "graphql", "pr"]
    image_lock, tool_lock, recipe = "build/locks/apko.base.lock.json", "build/locks/melange.lock", "build/melange.yaml"
    needs_release, no_release = [image_lock, "build/b.yaml"], [tool_lock, recipe]
    for what, changed, version, tags, env, calls_want, want in (   # want: VERSION after the step, None if never bumped
            ("all calls succeed", needs_release, "0.5.0", [], {}, ALL, "0.5.1"),
            ("the commit call fails", needs_release, "0.5.0", [], {"FAIL_GRAPHQL": "1"}, ["refs", "commit", "graphql", "delete"],
             "0.5.1"),
            ("the pull request call fails", needs_release, "0.5.0", [], {"FAIL_PR": "1"},
             ["refs", "commit", "graphql", "pr", "delete"], "0.5.1"),
            ("the branch cannot be created", needs_release, "0.5.0", [], {"FAIL_REFS": "1"}, ["refs"], "0.5.1"),
            ("tags left by failed releases above main's patch", needs_release, "0.5.0", ["v0.5.1", "v0.5.2"], {}, ALL, "0.5.3"),
            ("tags all at or below main's patch", needs_release, "0.5.4", ["v0.5.1", "v0.5.2", "v0.5.3", "v0.5.4"], {}, ALL, "0.5.5"),
            ("tags of other lines and a non-numeric one are ignored", needs_release, "0.5.0",
             ["v0.5.1", "v0.5.7-rc1", "v0.6.9", "v1.5.9"], {}, ALL, "0.5.2"),
            ("patch numbers compare as numbers", needs_release, "0.5.0", ["v0.5.9", "v0.5.10", "v0.5.2"], {}, ALL, "0.5.11"),
            ("the tags cannot be read", needs_release, "0.5.0", ["v0.5.1"], {"FAIL_LS_REMOTE": "1"}, [], None),
            ("only build-tool inputs changed", no_release, "0.5.0", [], {}, ALL, "0.5.0"),
            ("only build-tool inputs changed, a tag above", no_release, "0.5.0", ["v0.5.2"], {}, ALL, "0.5.0"),
            ("an image package lock beside a tool lock", [tool_lock, image_lock], "0.5.0", [], {}, ALL, "0.5.1")):
        succeed = calls_want == ALL
        scratch = tempfile.mkdtemp(prefix="ciw-wbranch."); ws = scratch + "/ws"
        try:
            os.makedirs(ws + "/build/locks"); os.makedirs(ws + "/bin"); open(scratch + "/summary.md", "w").write("SUMMARY TEXT")
            open(scratch + "/tags", "w").write("".join(tag(t) for t in tags))
            open(ws + "/VERSION", "w").write(version + "\n"); 
            for f in (image_lock, tool_lock, recipe): open(ws + "/" + f, "w").write("old\n")
            if not os.path.exists(base + "/bin/nothing-to-release.sh"): fail("bin/nothing-to-release.sh is missing")
            shutil.copy(base + "/bin/nothing-to-release.sh", ws + "/bin/")
            os.makedirs(ws + "/.github/scripts")
            shutil.copy(base + "/.github/scripts/version.sh", ws + "/.github/scripts/")
            subprocess.run("git init -q . && git add -A && git -c user.name=t -c user.email=t@t commit -qm x",
                           shell=True, cwd=ws, check=True)
            for f in changed: open(ws + "/" + f, "w").write("new\n")
            wolfi_stubs(scratch, **BRANCH_STUBS)
            e = {"GH_TOKEN": APP_TOKEN, "FAIL_REFS": "", "FAIL_GRAPHQL": "", "FAIL_PR": "", "FAIL_LS_REMOTE": ""}
            e.update(env)
            r, calls = wolfi_run(step, scratch, ws, e)
            if (r.returncode == 0) != succeed:
                fail("%s: the step exits %d" % (what, r.returncode))
            x, y = version.split(".")[:2]
            ls = [c for c in calls if c[:2] == ["git", "ls-remote"]]
            want_ls = [["git", "ls-remote", "--tags", "--refs", "origin", "v%s.%s.*" % (x, y)]]
            if ls != want_ls and not (changed == no_release and ls == []):
                fail("%s: the ls-remote calls are %s" % (what, ls))
            seen = scratch + "/version-at-refs"
            if want is None:
                if os.path.exists(seen): fail("%s: a branch was created after the tags could not be read" % what)
            else:
                if open(ws + "/VERSION").read() != want + "\n":
                    fail("%s: VERSION reads %r, want %r" % (what, open(ws + "/VERSION").read(), want + "\n"))
                if not os.path.exists(seen) or open(seen).read() != want + "\n":
                    fail("%s: VERSION was not bumped to %s before the branch was created" % (what, want))
            if APP_TOKEN in open(scratch + "/log").read() or APP_TOKEN in r.stdout + r.stderr:
                fail("%s: the token is in an argument or in the output" % what)
            got, branch = [], None
            for c in calls:
                if c[:2] == ["gh", "api"] and c[2].endswith("/git/refs"):
                    branch = c[4][len("ref=refs/heads/"):]
                    if c != ["gh", "api", "repos/fosterstack/cache/git/refs", "-f", "ref=refs/heads/" + branch,
                             "-f", "sha=" + PARENT]:
                        fail("%s: the refs call is %s" % (what, c))
                    stamp = branch[len("hotfix/wolfi-refresh-"):]
                    shape = "".join("9" if ch.isdigit() else ch for ch in stamp)
                    if not branch.startswith("hotfix/wolfi-refresh-") or shape != "9999-99-99-999999":
                        fail("branch name %r" % branch)
                    got.append("refs")
                elif c[0] == "python3":
                    got.append("commit")
                    if c[1:5] != ["-I", "-B", ".github/scripts/refresh.py", "commit-input"] \
                            or c[6] != "fosterstack/cache" or c[8] != branch or c[9] != PARENT \
                            or c[11] != "SUMMARY TEXT" or sorted(c[12:]) != sorted(changed + (["VERSION"] if want != version else [])):
                        fail("%s: commit-input is called with %s" % (what, c[1:]))
                    graphql_in = c[7]
                elif c[:3] == ["gh", "api", "graphql"]:
                    got.append("graphql")
                    if c != ["gh", "api", "graphql", "--input", graphql_in]:
                        fail("%s: the graphql call is %s" % (what, c))
                elif c[:3] == ["gh", "api", "-X"]:
                    got.append("delete")
                    if c != ["gh", "api", "-X", "DELETE", "repos/fosterstack/cache/git/refs/heads/" + branch]:
                        fail("%s: the delete call is %s" % (what, c))
                elif c[:3] == ["gh", "pr", "create"]:
                    got.append("pr")
                    if c[3:] != ["--repo", "fosterstack/cache", "--base", "main", "--head", branch, "--title", c[10],
                                 "--body-file", scratch + "/summary.md"]: fail("%s: the pr call is %s" % (what, c))
                elif c[0] != "git": fail("%s: an unexpected call %s" % (what, c))
            if got != calls_want: fail("%s: the calls are %s, want %s" % (what, got, calls_want))
            if any(c[0] == "git" and c[1] not in ("rev-parse", "ls-files", "ls-remote")
                   and c[1:4] != ["-c", "core.quotePath=false", "diff"] for c in calls):
                fail("%s: an unexpected git call" % what)
        finally: shutil.rmtree(scratch, ignore_errors=True)

def check_r3_tripwire(d, base):   # the golang-jwt tripwire step and every word of it are gone from ci.yml
    text = open(base + "/.github/workflows/ci.yml").read()
    for w in ("golang-jwt", "CVE-2024-51744"):
        if w in text: fail("ci.yml still names %s" % w)

def all_steps(d): return [(jn, s_) for jn, j in d["jobs"].items() for s_ in j.get("steps") or []]
def named(steps, name): return [s_ for s_ in steps if s_.get("name") == name]

def check_a_gone(d, base):   # steps that only compiled, built for CodeQL, checked pins' form or gated apart are gone
    ci, cand = job(d, "ci")["steps"], job(d, "candidate")["steps"]
    for jn, s_ in all_steps(d):
        r = run_of(s_)
        if "go build" in r and "go test" not in r: fail("the step %r only compiles: %s" % (s_.get("name"), r.strip()))
        if "fscache-fips" in r: fail("the step %r still names the -fips build output" % s_.get("name"))
        if "autobuild" in str(s_.get("uses", "")) or "autobuild" in str(s_.get("name", "")):
            fail("the step %r is an autobuild" % s_.get("name"))
        if "grype db update" in r: fail("the step %r still runs grype db update" % s_.get("name"))
    find(ci, step_run("GOFIPS140=", "GODEBUG=fips140=only", "go test"), "running the FIPS test run")
    if named(ci, "every pin uses a plain form"): fail("the step `every pin uses a plain form` is still there")
    pins = [s_ for s_ in ci if "test_pin_plain_forms.py" in run_of(s_)]
    if len(pins) != 1 or "Gradle wrapper" not in pins[0].get("name", ""):
        fail("test_pin_plain_forms.py (it proves the Gradle wrapper jar and sum are checked) runs in %d steps, "
             "want one whose name says Gradle wrapper" % len(pins))
    if job(d, "candidate").get("name", "candidate") != "candidate":
        fail("the job candidate's check name is not candidate")
    dl = [s_ for s_ in cand if str(s_.get("uses", "")).startswith("actions/download-artifact@")]
    if len(dl) != 1: fail("candidate has %d download-artifact steps, want one" % len(dl))
    w = dl[0].get("with") or {}
    if w.get("pattern") != "apk-*" or w.get("merge-multiple") is not True:
        fail("the download-artifact step has pattern %r and merge-multiple %r, want apk-* and true"
             % (w.get("pattern"), w.get("merge-multiple")))
    allinst = [s_ for s_ in cand if "install-scanner.sh" in run_of(s_)]
    inst = [s_ for s_ in allinst
            if "install-scanner.sh crane" not in run_of(s_)]   # the push step installs crane for itself
    if len(inst) != 1: fail("%d candidate steps run install-scanner.sh, want one for both scanners" % len(inst))
    if [s_.get("name") for s_ in allinst if s_ not in inst] != ["push the candidate images to the private package"]:
        fail("the only other candidate step that installs a tool is the push step, with crane")
    lines = [l.strip() for l in run_of(inst[0]).strip().splitlines()]
    if lines != ["bash bin/install-scanner.sh grype", "bash bin/install-scanner.sh osv-scanner"]:
        fail("the scanner step runs %r, want the grype line and the osv-scanner line" % lines)

def check_a_lint(d, base):   # one golangci-lint step runs both commands through go run; no install step, no PATH line
    ci = job(d, "ci")["steps"]
    for s_ in ci:
        r = run_of(s_)
        if "go install" in r or "PATH" in r: fail("the step %r installs a tool or sets PATH: %s" % (s_.get("name"), r))
    lint = [s_ for s_ in ci if "golangci" in run_of(s_)]
    if len(lint) != 1: fail("%d steps run golangci-lint, want one" % len(lint))
    step = lint[0]
    scratch = tempfile.mkdtemp(prefix="ciw-lint.")
    try:
        os.makedirs(scratch + "/bin")
        open(scratch + "/bin/go", "w").write('#!/bin/bash\necho "$*" >> "$GO_LOG"\n'); os.chmod(scratch + "/bin/go", 0o755)
        env = step_env(base, d, job(d, "ci"), step, scratch, {"PATH": scratch + "/bin:/usr/bin:/bin",
                                                              "GO_LOG": scratch + "/calls"})
        r = subprocess.run(bash_of(step) + [run_of(step)], cwd=scratch, env=env, capture_output=True, text=True,
                           timeout=60)
        if r.returncode != 0: fail("the lint step fails under a stand-in go: %s" % (r.stdout + r.stderr)[-160:])
        pkg = "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0"
        got = open(scratch + "/calls").read().splitlines()
        if got != ["run %s config verify" % pkg, "run %s run ./..." % pkg]:
            fail("the lint step ran %r, want go run of the pinned linter for `config verify`, then `run ./...`" % got)
    finally: shutil.rmtree(scratch, ignore_errors=True)

def find_step(steps, pred, what): return steps[find(steps, pred, what)]

def check_a_ems(d, base):   # the EMS step passes the digests.json that build.sh wrote, rebuilt by no jq line
    c = job(d, "candidate")
    step = find_step(c["steps"], step_run("check-fips.sh"), "running check-fips.sh")
    if "jq" in run_of(step) or "RUNNER_TEMP/digests.json" in run_of(step):
        fail("the EMS step still rebuilds digests.json: %s" % run_of(step).strip())
    scratch = tempfile.mkdtemp(prefix="ciw-ems.")
    try:
        os.makedirs(scratch + "/repo/bin"); os.makedirs(scratch + "/rt")
        open(scratch + "/repo/bin/check-fips.sh", "w").write('#!/bin/bash\necho "$*" > "$ARGS_LOG"\n')
        env = step_env(base, c, c, step, scratch, {"ARGS_LOG": scratch + "/args", "RUNNER_TEMP": scratch + "/rt",
                                                   "PATH": "/usr/bin:/bin"})
        r = subprocess.run(bash_of(step) + [run_of(step)], cwd=scratch + "/repo", env=env, capture_output=True,
                           text=True, timeout=60)
        if r.returncode != 0: fail("the EMS step fails: %s" % (r.stdout + r.stderr)[-160:])
        args = open(scratch + "/args").read().split()
        if args[args.index("--digests") + 1:][:1] != ["digests.json"]:
            fail("the EMS step gives check-fips.sh %r, want --digests digests.json" % args)
    finally: shutil.rmtree(scratch, ignore_errors=True)

def check_a_grype(d, base):   # the Grype step reads each image id from its .id file, which holds the digest alone
    c = job(d, "candidate")
    step = find_step(c["steps"], step_run("grype-scan.sh"), "running grype-scan.sh")
    if "awk" in run_of(step): fail("the Grype step still uses awk on the .id file")
    scratch = tempfile.mkdtemp(prefix="ciw-grype.")
    try:
        os.makedirs(scratch + "/repo/bin"); os.makedirs(scratch + "/repo/dist"); os.makedirs(scratch + "/arc")
        os.makedirs(scratch + "/bin")
        open(scratch + "/repo/dist/a.tar.gz", "w").close()
        for v in ("production", "fips"):
            for a in ("amd64", "arm64"):
                open("%s/arc/cand-%s-%s.id" % (scratch, v, a), "w").write("sha256:%s%s\n" % (v[:1], a))
        open(scratch + "/repo/bin/grype-scan.sh", "w").write('#!/bin/bash\necho "$1 ${EXPECT_IMAGE_ID-unset}" >> "$GS_LOG"\n')
        os.chmod(scratch + "/repo/bin/grype-scan.sh", 0o755)
        open(scratch + "/bin/grype", "w").write('#!/bin/bash\necho "grype $*" >> "$GS_LOG"\n')
        os.chmod(scratch + "/bin/grype", 0o755)
        text = run_of(step).replace("/tmp/", scratch + "/")
        env = step_env(base, c, c, step, scratch, {"GS_LOG": scratch + "/calls", "PATH": scratch + "/bin:/usr/bin:/bin"})
        r = subprocess.run(bash_of(step) + [text], cwd=scratch + "/repo", env=env, capture_output=True, text=True,
                           timeout=60)
        if r.returncode != 0: fail("the Grype step fails: %s" % (r.stdout + r.stderr)[-160:])
        got = open(scratch + "/calls").read().splitlines()
        if any(l.startswith("grype ") for l in got): fail("the Grype step runs grype itself: %s" % got)
        for v in ("production", "fips"):
            for a in ("amd64", "arm64"):
                want = "docker-archive:%s/arc/cand-%s-%s.tar sha256:%s%s" % (scratch, v, a, v[:1], a)
                if want not in got: fail("the Grype step did not scan %r with the id from its .id file: %s" % (want, got))
        if not any(l.startswith("file:dist/a.tar.gz ") for l in got): fail("the Grype step did not scan dist/*.tar.gz")
    finally: shutil.rmtree(scratch, ignore_errors=True)

CODEQL_REFS = [("dependabot/x", False), ("develop", True), ("release/v0.4", True), ("feature/y", True)]
def check_codeql(d, base):   # init and analyze run on every branch but dependabot/*, evaluated for each kind of ref
    steps = job(d, "ci")["steps"]
    for what in ("init", "analyze"):
        step = find_step(steps, lambda s_: str(s_.get("uses", "")).startswith("github/codeql-action/%s@" % what),
                         "using github/codeql-action/%s" % what)
        for ref, runs in CODEQL_REFS:
            ctx = {"ref_name": ref, "ref": "refs/heads/" + ref, "matrix.chip": "amd64"}
            got = bool(gh_eval(unwrap(step["if"]), ctx)) if "if" in step else True
            if got != runs:
                fail("CodeQL %s %s on %s, want %s" % (what, "runs" if got else "is skipped", ref,
                                                      "to run" if runs else "to be skipped"))

def check_r4_names(d, base):   # the job ids and names the required checks use stay
    if sorted(d["jobs"]) != ["candidate", "ci"]: fail("the jobs are %s, want candidate and ci" % sorted(d["jobs"]))
    if job(d, "ci").get("name") != "ci (${{ matrix.chip }})": fail("job ci lost its name `ci (<chip>)`")
    if job(d, "candidate").get("name", "candidate") != "candidate": fail("job candidate's check name is not candidate")

def wf_step(base, wf, jobid, name):   # the one step of that name in a job of another workflow file
    d = yaml.safe_load(open(base + "/.github/workflows/" + wf).read())
    got = [s_ for s_ in job(d, jobid).get("steps") or [] if s_.get("name") == name]
    if len(got) != 1: fail("%s job %s has %d steps named %r, want 1" % (wf, jobid, len(got), name))
    return got[0]
def run_lines(s_): return [l.strip() for l in run_of(s_).split("\n") if l.strip() and not l.strip().startswith("#")]

def check_crane_candidate_push(d, base):   # the candidate images are pushed to the private package with crane
    push = "push the candidate images to the private package"
    lines = run_lines(find_step(job(d, "candidate")["steps"], lambda s_: s_.get("name") == push, "named " + push))
    want = ['bash bin/install-scanner.sh crane',
            'crane auth login ghcr.io -u "$GITHUB_ACTOR" --password-stdin <<< "$REGISTRY_TOKEN"',
            'crane push out/production "${PACKAGE}:${version}"', 'crane push out/fips "${PACKAGE}:${version}-fips"']
    for w in want:
        if w not in lines: fail("the candidate push step has no line %r: %s" % (w, lines))
    if [l for l in lines if "skopeo" in l]: fail("the candidate push step still uses skopeo: %s" % lines)
    if not (lines.index(want[0]) < lines.index(want[1]) < lines.index(want[2]) < lines.index(want[3])):
        fail("the candidate push lines are out of order (install, login, push production, push fips): %s" % lines)

def check_crane_release_compare(d, base):   # the compare step logs in with crane under DOCKER_CONFIG, then compares
    name = "the release images are the candidate, and are in the candidate registry by their digest"
    st = wf_step(base, "release.yml", "compare", name)
    lines = run_lines(st)
    want = ['export DOCKER_CONFIG="$RUNNER_TEMP/candidate-docker"', 'bash bin/install-scanner.sh crane',
            'crane auth login ghcr.io -u "$GITHUB_ACTOR" --password-stdin <<< "$REGISTRY_TOKEN"']
    for w in want:
        if w not in lines: fail("the release compare step has no line %r: %s" % (w, lines))
    if not lines[-1].startswith("bash bin/release-candidate-compare.sh "):
        fail("the compare script is not the last line: %s" % lines)
    if not (lines.index(want[0]) < lines.index(want[1]) < lines.index(want[2]) < len(lines) - 1):
        fail("the release compare lines are out of order (DOCKER_CONFIG, install, login, compare): %s" % lines)
    if "REGISTRY_AUTH_FILE" in run_of(st) or "skopeo" in "\n".join(lines):
        fail("the release compare step still sets REGISTRY_AUTH_FILE or calls skopeo")

def check_crane_persona_copy(d, base):   # the persona job copies the candidate to its local registry with crane
    st = wf_step(base, "promote.yml", "personas", "put the candidate, by its digest, in the registry on this runner")
    lines = run_lines(st)
    want = ['bash bin/install-scanner.sh crane',
            'crane auth login ghcr.io -u "$GITHUB_ACTOR" --password-stdin <<< "$GH_TOKEN"',
            'crane copy "${CANDIDATE%:*}@${DIGEST}" localhost:5000/cache:rc']
    for w in want:
        if w not in lines: fail("the persona copy step has no line %r: %s" % (w, lines))
    if [l for l in lines if "skopeo" in l]: fail("the persona copy step still uses skopeo: %s" % lines)
    if not (lines.index(want[0]) < lines.index(want[1]) < lines.index(want[2])):
        fail("the persona copy lines are out of order: %s" % lines)

PKG = "orgs/fosterstack/packages/container/cache-candidates/versions"
# stand-ins for gh and skopeo over one state file: it answers only the calls the cleanup needs, refuses to delete what
# is not there, and fails the delete numbered fail_at
CLEAN_STUB = """#!/usr/bin/env -S python3 -I -S
import json, os, subprocess, sys
PKG, path = %r, os.environ["STATE"]
s, a = json.load(open(path)), sys.argv[1:]
def end(rc, out=""):
    json.dump(s, open(path, "w")); sys.stdout.write(out); sys.exit(rc)
def refuse(why):
    s["refused"].append(why + ": " + " ".join(sys.argv)); end(1)
if sys.argv[0].endswith("skopeo"):
    digest = a[-1].partition("docker://ghcr.io/fosterstack/cache-candidates@")[2]
    if a[0] != "inspect" or "--raw" not in a: refuse("skopeo call")
    for v in s["versions"]:
        if v["name"] != digest: continue
        parts = [{"digest": d} for d in v["parts"]]
        end(0, json.dumps({"manifests": parts} if parts else {}))
    end(1)
paged, method, jq, url = False, "GET", None, None
if a[:1] != ["api"]: refuse("gh call")
rest = iter(a[1:])
for x in rest:
    if x == "--paginate": paged = True
    elif x in ("-X", "--method"): method = next(rest)
    elif x in ("--jq", "-q"): jq = next(rest)
    elif url is None and not x.startswith("-"): url = x
    else: refuse("gh argument")
if method == "GET" and url == PKG:
    all_ = [{"id": v["id"], "name": v["name"], "metadata": {"container": {"tags": v["tags"]}}} for v in s["versions"]]
    pages = [all_[i:i + 3] for i in range(0, len(all_), 3)]
    pages = pages if paged else pages[:1]
    if jq is None: end(0, json.dumps([v for p in pages for v in p]))
    end(0, "".join(subprocess.run(["jq", "-r", jq], input=json.dumps(p), capture_output=True, text=True,
                                  check=True).stdout for p in pages))
tagref = "repos/fosterstack/cache/git/refs/tags/"
if method != "DELETE" or not (url.startswith(PKG + "/") or url.startswith(tagref)): refuse("gh request")
s["deletes"] += 1
if s["deletes"] == s["fail_at"]: end(1)
if url.startswith(tagref):
    t = url[len(tagref):]
    if t not in s["tags"]: end(1)
    s["tags"].remove(t); s["log"].append("tag " + t)
else:
    got = [v for v in s["versions"] if str(v["id"]) == url[len(PKG) + 1:]]
    if not got: end(1)
    s["versions"].remove(got[0]); s["log"].append("image " + got[0]["name"])
end(0)
""" % PKG

def clean_step(base):
    steps = yaml.safe_load(open(base + "/.github/workflows/promote.yml").read())["jobs"]["finish"]["steps"]
    i = find(steps, lambda s: str(s.get("name", "")).startswith("delete the CI tags"), "named delete the CI tags...")
    return steps, i

def clean_scenario(scratch):   # the checkout of the start commit, and what the repository and the package hold
    ws = scratch + "/ws"; os.makedirs(ws)
    genv = dict(os.environ, HOME=scratch, GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t.test",
                GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t.test")
    def git(*a):
        return subprocess.run(["git"] + list(a), cwd=ws, env=genv, check=True, capture_output=True,
                              text=True).stdout.strip()
    tags, ci = [], {}
    def commit(key, *merge):
        if merge: git("merge", "-q", "--no-ff", "-m", key, *merge)
        else: git("commit", "-q", "--allow-empty", "-m", key)
        ci[key] = "0.5.0-g" + git("rev-parse", "--short=7", "HEAD")
        git("tag", ci[key]); tags.append(ci[key])
    def plain(t): git("tag", t); tags.append(t)
    git("init", "-q", "-b", "develop")
    commit("old"); plain("v0.4.0"); plain("nightly")
    commit("older")
    git("checkout", "-q", "-b", "side"); commit("side")
    git("checkout", "-q", "develop"); commit("mainline")
    commit("merge", "side")
    commit("start"); plain("v0.5.0"); start = git("rev-parse", "HEAD")
    commit("newer")
    git("checkout", "-q", "-b", "unmerged", start); commit("unmerged")
    git("checkout", "-q", "--detach", start)
    versions = []
    def version(name, vtags, parts=()):
        versions.append({"id": 100 + len(versions), "name": "sha256:" + name, "tags": list(vtags),
                         "parts": ["sha256:" + p for p in parts]})
    def image(key, parts, fips_parts, extra=()):
        version(key, [ci[key]] + list(extra), parts)
        version(key + "-fips", [ci[key] + "-fips"], fips_parts)
        for p in list(parts) + list(fips_parts):
            if "sha256:" + p not in [v["name"] for v in versions]: version(p, [])
    image("old", ["old-part", "shared-with-start"], ["old-fips-part"])
    image("older", ["older-part"], ["older-fips-part"], extra=[ci["unmerged"] + "-also"])
    image("side", ["side-part", "shared-by-two-deleted"], ["side-fips-part"])
    image("mainline", ["mainline-part", "shared-by-two-deleted"], ["mainline-fips-part"])
    image("merge", ["merge-part"], ["merge-fips-part"])
    for key in ("start", "newer", "unmerged"):
        image(key, [key + "-part"] + (["shared-with-start"] if key == "start" else []), [key + "-fips-part"])
    version("named-by-no-index", [])
    gone = ["old", "older", "side", "mainline", "merge"]
    gone_images = {"sha256:" + n for k in gone for n in (k + "-fips", k + "-fips-part")}
    gone_images |= {"sha256:" + n for n in ("old", "old-part", "side", "side-part", "mainline", "mainline-part",
                                            "shared-by-two-deleted", "merge", "merge-part")}
    want = {"tags": sorted(set(tags) - {ci[k] for k in gone}),
            "images": sorted(v["name"] for v in versions if v["name"] not in gone_images)}
    state = {"versions": versions, "tags": tags, "log": [], "refused": [], "deletes": 0, "fail_at": 0}
    return ws, genv, start, state, want

def clean_run(step, scratch, ws, genv, start, state, fail_at=0):   # one Promote run's step on a fresh checkout
    for t in subprocess.run(["git", "tag"], cwd=ws, env=genv, capture_output=True, text=True).stdout.split():
        if t not in state["tags"]:
            subprocess.run(["git", "tag", "-d", t], cwd=ws, env=genv, check=True, stdout=subprocess.DEVNULL)
    state.update(log=[], deletes=0, fail_at=fail_at)
    json.dump(state, open(scratch + "/state", "w"))
    env = dict(genv, PATH=scratch + "/bin:" + os.environ.get("PATH", "/usr/bin:/bin"), STATE=scratch + "/state",
               GITHUB_ACTIONS="true", GITHUB_WORKSPACE=ws, GITHUB_REPOSITORY="fosterstack/cache", GITHUB_SHA=start,
               GITHUB_ACTOR="ci", RUNNER_TEMP=scratch)
    for k, v in (("REPO", "fosterstack/cache"), ("GH_TOKEN", "token")):
        if k in (step.get("env") or {}): env[k] = v
    r = subprocess.run(bash_of(step) + [run_of(step)], cwd=ws, env=env, capture_output=True, text=True, timeout=60)
    state.clear(); state.update(json.load(open(scratch + "/state")))
    if state["refused"]: fail("a call the cleanup has no need of: %s" % state["refused"][0])
    return r

def clean_setup(scratch):
    os.makedirs(scratch + "/bin")
    for n in ("gh", "skopeo"):
        open(scratch + "/bin/" + n, "w").write(CLEAN_STUB); os.chmod(scratch + "/bin/" + n, 0o755)
    return clean_scenario(scratch)

def clean_left(state, want, when):
    got = {"tags": sorted(state["tags"]), "images": sorted(v["name"] for v in state["versions"])}
    for k in got:
        lost, kept = sorted(set(want[k]) - set(got[k])), sorted(set(got[k]) - set(want[k]))
        if lost or kept: fail("%s: %s wrongly deleted %s, wrongly left %s" % (when, k, lost, kept))

def check_clean_checkout(d, base):
    steps, i = clean_step(base)
    pins = {s["uses"] for j in yaml.safe_load(open(base + "/.github/workflows/promote.yml").read())["jobs"].values()
            for s in j["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")}
    co = [s for s in steps[:i] if str(s.get("uses", "")).startswith("actions/checkout@")]
    if len(co) != 1: fail("job finish has %d checkout steps before the cleanup, want 1" % len(co))
    want = {"ref": "${{ github.sha }}", "fetch-depth": 0, "persist-credentials": False}
    if len(pins) != 1 or co[0].get("with") != want:
        fail("the checkout is not the file's pinned one with %s: %s" % (want, co[0].get("with")))

def check_clean_choice(d, base):   # which tags and images go; then a run with nothing left
    steps, i = clean_step(base)
    scratch = tempfile.mkdtemp(prefix="ciw-clean.")
    try:
        ws, genv, start, state, want = clean_setup(scratch)
        r = clean_run(steps[i], scratch, ws, genv, start, state)
        if r.returncode != 0: fail("the step exits %d: %s" % (r.returncode, r.stderr.strip()[-160:]))
        clean_left(state, want, "after one run")
        kinds = [l.split()[0] for l in state["log"]]
        if kinds != sorted(kinds): fail("a git tag is deleted before the images: %s" % kinds)
        r = clean_run(steps[i], scratch, ws, genv, start, state)
        if r.returncode != 0 or state["log"]:
            fail("a run with nothing left exits %d and deletes %s" % (r.returncode, state["log"]))
    finally: shutil.rmtree(scratch, ignore_errors=True)

def check_clean_rerun(d, base):   # an image, a part or a git tag delete fails once: that run fails, the next finishes
    steps, i = clean_step(base)
    for point in ("the first delete", "the second delete", "a git tag delete"):
        scratch = tempfile.mkdtemp(prefix="ciw-clean.")
        try:
            ws, genv, start, state, want = clean_setup(scratch)
            images = len(state["versions"]) - len(want["images"])
            n = {"the first delete": 1, "the second delete": 2, "a git tag delete": images + 2}[point]
            r = clean_run(steps[i], scratch, ws, genv, start, state, fail_at=n)
            if r.returncode == 0: fail("%s failed and the step passed" % point)
            r = clean_run(steps[i], scratch, ws, genv, start, state)
            if r.returncode != 0: fail("the rerun after %s failed exits %d" % (point, r.returncode))
            clean_left(state, want, "the rerun after %s failed" % point)
        finally: shutil.rmtree(scratch, ignore_errors=True)

CHECKS = {"agone": check_a_gone, "alint": check_a_lint, "aems": check_a_ems, "agrype": check_a_grype,
          "codeql": check_codeql, "c9": check_c9, "d3": check_d3, "d6": check_d6, "stages": check_stages,
          "gates": check_gates, "uploads": check_uploads,
          "r3": check_r3, "r2summary": check_r2_summary, "relsummary": check_release_summary, "r2tar": check_r2_tar,
          "wshape": check_wolfi_workflow, "wopen": check_wolfi_open, "wfail": check_wolfi_failed,
          "wclone": check_wolfi_clone, "wbranch": check_wolfi_branch,
          "r3tripwire": check_r3_tripwire, "r4names": check_r4_names,
          "cranepush": check_crane_candidate_push, "cranecompare": check_crane_release_compare,
          "cranepersona": check_crane_persona_copy,
          "cleancheckout": check_clean_checkout, "cleanchoice": check_clean_choice, "cleanrerun": check_clean_rerun}
def check(name, base):
    if name not in CHECKS: fail("unknown check " + name)
    CHECKS[name](load(base), base)

if __name__ == "__main__": check(sys.argv[2], sys.argv[3])
PY
chk() { python3 -I "$work/ciw.py" chk "$@" 2>&1 | head -c 300; return "${PIPESTATUS[0]}"; }
for c in agone alint aems agrype codeql c9 d3 d6 stages gates uploads r3 r2summary relsummary r2tar \
  wshape wopen wfail wclone wbranch r3tripwire r4names cranepush cranecompare cranepersona \
  cleancheckout cleanchoice cleanrerun; do
  if out=$(chk "$c" "$root"); then ok "real repository: check $c"; else bad "real repository: check $c -> $out"; fi
done

echo "ci-workflow: $pass passed, $failn failed"
[ "$failn" = 0 ]
