#!/usr/bin/env bash
# proves: REQ-PROMOTE-001-AC1, REQ-PROMOTE-001-AC2, REQ-PROMOTE-001-AC3, REQ-PROMOTE-001-AC4, REQ-PROMOTE-001-AC6, REQ-PROMOTE-001-AC7, REQ-PROMOTE-001-AC8, REQ-PROMOTE-001-AC9
# promote.yml (promotion of the develop candidate to a release branch). The real workflow must pass the judge, and each
# mutated copy (made through the parsed document) must be rejected for the reason its tag names ("AC4 merge" and so
# on), so a crash or an unrelated failure is not a catch. What a step does is proved by running its shell with stub
# skopeo and gh programs that record their calls (and a real git repository where the step reads tags); wiring is
# compared by equality on the parsed workflow. PROMOTE_YML points the judge at another copy of the workflow.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
real="${PROMOTE_YML:-$root/.github/workflows/promote.yml}"
work=$(mktemp -d -t cache3-tests.XXXXXX); trap 'rm -rf "$work"' EXIT
pass=0 failn=0

# judge <workflow file> [acN]: runs the per-AC functions (one, when acN is given) and prints ok or the failures
judge() { python3 - "$1" "${2:-}" <<'PY'
import base64, hashlib, json, os, shutil, subprocess, sys, tempfile, yaml

path, only = sys.argv[1], sys.argv[2]
try:
    d = yaml.load(open(path), Loader=yaml.BaseLoader)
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
text = lambda o: "\n".join(strs(o))
steps = lambda j: [s for s in (j.get("steps") or []) if isinstance(s, dict)]
run = lambda j: "\n".join(str(s.get("run", "")) for s in steps(j))
jobs = d.get("jobs") or {}
J = lambda n: jobs.get(n) or {}
def needs(j):
    n = j.get("needs") or []
    return [n] if isinstance(n, str) else list(n)
def step(j, prefix):
    return next((s for s in steps(j) if str(s.get("name", "")).startswith(prefix)), None)
def cond(j):
    c = str(j.get("if", "")).strip()
    return c[3:-2].strip() if c.startswith("${{") and c.endswith("}}") else c
def envname(j):
    e = j.get("environment")
    return e.get("name") if isinstance(e, dict) else e
def need(jn, prefix, tag):
    st = step(J(jn), prefix)
    if st is None: B(tag, "job %s has no step named %s..." % (jn, prefix))
    return st
def plan_out(k): return "${{ needs.plan.outputs.%s }}" % k

# ---- the sandbox: stub programs, a scene (folder, call log, registry fixtures, GitHub state) per run ----
tmp = tempfile.mkdtemp(prefix="cache3-promote.")
BIN = os.path.join(tmp, "bin"); os.makedirs(BIN)
REALGIT = shutil.which("git")
STUBPY = r'''
import base64, json, os, subprocess, sys
cmd, args = sys.argv[1], sys.argv[2:]
def log(rec): open(os.environ["STUB_LOG"], "a").write(json.dumps(rec) + "\n")
def die(msg, code=1):
    sys.stderr.write(msg + "\n"); sys.exit(code)
def say(body, jq=None):
    if jq:
        r = subprocess.run(["jq", "-r", jq], input=body, capture_output=True, text=True)
        sys.stdout.write(r.stdout); sys.stderr.write(r.stderr); sys.exit(r.returncode)
    sys.stdout.write(body); sys.exit(0)
def flag(*names):
    for i, a in enumerate(args[:-1]):
        if a in names: return args[i + 1]
if cmd == "skopeo":
    log({"cmd": cmd, "args": args})
    if args[:1] == ["inspect"]:
        ref = args[-1].removeprefix("docker://")
        f = os.path.join(os.environ["STUB_FIX"], ref.replace("/", "_").replace(":", "_").replace("@", "_"))
        if not os.path.isfile(f): die("manifest unknown")
        sys.stdout.buffer.write(open(f, "rb").read()); sys.stdout.buffer.flush()
    sys.exit(0)
st = json.load(open(os.environ["GH_STATE"]))
def save(): json.dump(st, open(os.environ["GH_STATE"], "w"))
jq = flag("--jq", "-q")
if args[0] == "pr":
    head, base = flag("--head"), flag("--base")
    if args[1] == "list":
        log({"cmd": cmd, "args": args, "kind": "read"})
        say(json.dumps([{"number": p["number"]} for p in st["prs"] if p["head"] == head and p["base"] == base]), jq)
    log({"cmd": cmd, "args": args, "kind": "write", "method": "pr " + args[1], "head": head, "base": base,
         "title": flag("--title"), "body": flag("--body"), "body_file": flag("--body-file")})
    if args[1] != "create": die("unexpected gh pr " + args[1], 99)
    st["prs"].append({"number": len(st["prs"]) + 1, "head": head, "base": base}); save()
    say("https://example.invalid/pull/%d\n" % len(st["prs"]))
if args[0] != "api": die("unexpected gh " + args[0], 99)
rest, method, p, fields, i = args[1:], None, None, {}, 0
while i < len(rest):
    a = rest[i]
    if a in ("-X", "--method"): method = rest[i + 1]; i += 2
    elif a in ("-f", "-F", "--field", "--raw-field"):
        k, _, v = rest[i + 1].partition("="); fields[k] = v; i += 2
    elif a in ("--jq", "-q", "-H", "--header", "--input", "-t", "--template"): i += 2
    elif a.startswith("-"): i += 1
    else: p = p or a; i += 1
method = method or ("POST" if fields else "GET")
p, _, q = p.lstrip("/").partition("?")
query = dict(x.partition("=")[::2] for x in q.split("&") if x)
log({"cmd": cmd, "args": args, "kind": "read" if method == "GET" else "write", "method": method, "path": p,
     "fields": fields})
pkg = "orgs/fosterstack/packages/container/cache-candidates/versions"
if p == pkg and method == "GET": say(json.dumps(st["versions"]), jq)
if p == "repos/fosterstack/cache/actions/workflows/promote.yml/runs" and method == "GET":
    say(json.dumps({"workflow_runs": st["runs"]}), jq)
if p.startswith(pkg + "/") and method == "DELETE":
    if p[len(pkg) + 1:] in map(str, st["fail_versions"]): die("cannot delete version (HTTP 422)")
    keep = [v for v in st["versions"] if str(v["id"]) != p[len(pkg) + 1:]]
    if len(keep) == len(st["versions"]): die("Not Found (HTTP 404)")
    st["versions"] = keep; save(); sys.exit(0)
parts = p.split("/", 3)
if parts[0] != "repos" or len(parts) < 4: die("unexpected path " + p, 99)
r, br = parts[3], st["branches"]
if r.startswith("git/matching-refs/") and method == "GET":
    refs = {"refs/tags/" + t: sha for t, sha in st["tags"].items()}
    refs.update({"refs/heads/" + b: v["sha"] for b, v in br.items()})
    pre = "refs/" + r[len("git/matching-refs/"):]
    say(json.dumps([{"ref": k, "object": {"sha": v}} for k, v in refs.items() if k.startswith(pre)]), jq)
if r.startswith("git/ref/heads/") and method == "GET":
    b = r[len("git/ref/heads/"):]
    if b not in br: die("Not Found (HTTP 404)")
    say(json.dumps({"ref": "refs/heads/" + b, "object": {"sha": br[b]["sha"]}}), jq)
if r == "git/refs" and method == "POST":
    b = fields["ref"].removeprefix("refs/heads/")
    if b in br: die("Reference already exists (HTTP 422)")
    br[b] = {"sha": fields["sha"], "version": st["version_at"].get(fields["sha"], "")}; save(); say("{}", jq)
if r == "contents/VERSION" and method == "GET":
    b = query.get("ref", "")
    if b not in br: die("Not Found (HTTP 404)")
    content = base64.encodebytes(br[b]["version"].encode()).decode()
    say(json.dumps({"content": content, "sha": "blob-" + b}), jq)
if r == "contents/VERSION" and method == "PUT":
    b = fields.get("branch")
    if b not in br or fields.get("sha") != "blob-" + b: die("sha does not match (HTTP 409)")
    br[b]["version"] = base64.b64decode(fields["content"]).decode(); save(); say("{}", jq)
if r.startswith("git/refs/tags/") and method == "DELETE":
    t = r[len("git/refs/tags/"):]
    if t in st["fail_delete"] or t not in st["tags"]: die("cannot delete " + t + " (HTTP 422)")
    del st["tags"][t]; save(); sys.exit(0)
die("unexpected gh call: " + method + " " + p, 99)
'''
open(os.path.join(BIN, "stub.py"), "w").write(STUBPY)
for prog in ("skopeo", "gh"):
    f = os.path.join(BIN, prog)
    open(f, "w").write('#!/bin/sh\nexec python3 -I "%s/stub.py" %s "$@"\n' % (BIN, prog))
    os.chmod(f, 0o755)
# git is real; every call is noted, and a push is refused, since tags may go only through gh
f = os.path.join(BIN, "git")
open(f, "w").write('#!/bin/bash\necho "$*" >> "$STUB_LOG.git"\nfor a in "$@"; do\n'
                   '  [ "$a" = push ] && { echo push >> "$STUB_LOG.push"; exit 97; }\n'
                   'done\nexec %s "$@"\n' % REALGIT)
os.chmod(f, 0o755)
GENV = {"PATH": os.environ["PATH"], "HOME": tmp, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
def git(cwd, *a):
    return subprocess.run([REALGIT, *a], cwd=cwd, env=GENV, check=True, capture_output=True, text=True).stdout.strip()

nscene = [0]
def scene(state=None):
    nscene[0] += 1
    c = os.path.join(tmp, "scene%d" % nscene[0])
    s = {"cwd": os.path.join(c, "w"), "log": os.path.join(c, "log"), "fix": os.path.join(c, "fix"),
         "state": os.path.join(c, "state.json"), "out": os.path.join(c, "output")}
    os.makedirs(s["cwd"]); os.makedirs(s["fix"]); open(s["log"], "w").close()
    base = {"branches": {}, "version_at": {}, "prs": [], "versions": [], "tags": {}, "fail_delete": [],
            "fail_versions": [], "runs": []}
    json.dump({**base, **(state or {})}, open(s["state"], "w"))
    return s
def calls(s, cmd):
    return [c for c in (json.loads(x) for x in open(s["log"]) if x.strip()) if c["cmd"] == cmd]
def writes(s): return [c for c in calls(s, "gh") if c["kind"] == "write"]
def label(c): return (c.get("method", "") + " " + c.get("path", "")).strip()
def pushed(s): return os.path.exists(s["log"] + ".push")
def manifest(s, ref, body):
    open(os.path.join(s["fix"], ref.replace("/", "_").replace(":", "_").replace("@", "_")), "wb").write(body)

def go(st, s, fx, extra=None):
    """Runs the step's shell as the runner does (bash -eo pipefail), with the step's env keys set from fx."""
    env = {"PATH": BIN + os.pathsep + os.environ["PATH"], "HOME": s["cwd"], "GITHUB_ACTOR": "ci-actor",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "STUB_LOG": s["log"],
           "STUB_FIX": s["fix"], "GH_STATE": s["state"]}
    for k in st.get("env") or {}: env[k] = fx.get(k, "")
    env.update(extra or {})
    try:
        return subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", str(st.get("run", ""))],
                              cwd=s["cwd"], env=env, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess([], 124, "", "timed out")
def why(r): return "exit %d: %s" % (r.returncode, ((r.stderr or "").strip().splitlines() or [""])[-1][:100])

CAND = "ghcr.io/fosterstack/cache-candidates"
ORDER = ["plan", "acceptance", "cut", "personas", "acceptance-release", "cleanup"]
DG, DGF = "sha256:" + "a" * 64, "sha256:" + "b" * 64

# ---- AC1: triggers, the plan's guard and condition ----
def ac1():
    on = d.get("on") or {}
    if not isinstance(on, dict) or sorted(on) != ["workflow_dispatch", "workflow_run"]:
        B("AC1 triggers", "not exactly workflow_dispatch and workflow_run: %s" % on)
        return
    inp = (on["workflow_dispatch"] or {}).get("inputs") or {}
    b = inp.get("bump") or {}
    if sorted(inp) != ["bump"] or b.get("type") != "choice" or b.get("required") != "true" \
            or sorted(b.get("options") or []) != ["major", "minor"]:
        B("AC1 bump input", "need one required choice input bump with options minor and major: %s" % inp)
    want = {"workflows": ["CI"], "types": ["completed"], "branches": ["release/**"]}
    if on["workflow_run"] != want: B("AC1 workflow_run", "need %s, have %s" % (want, on["workflow_run"]))
    if sorted(jobs) != sorted(ORDER): B("AC1 jobs", "jobs are %s, want %s" % (sorted(jobs), sorted(ORDER)))
    want = "github.event_name == 'workflow_dispatch' || (github.event.workflow_run.conclusion == 'success' && " \
           "startsWith(github.event.workflow_run.head_branch, 'release/'))"
    if cond(J("plan")) != want: B("AC1 plan if", "plan runs on %s" % cond(J("plan")))
    first = (steps(J("plan")) or [None])[0]
    if first is None: B("AC1 plan guard", "plan has no step"); return
    for ref, event, code in (("refs/heads/x", "workflow_dispatch", 1), ("refs/heads/develop", "workflow_dispatch", 0)):
        r = go(first, scene(), {}, {"REF": ref, "EVENT": event})
        if (r.returncode == 0) != (code == 0):
            B("AC1 plan guard", "%s on %s ended with %s, want %d" % (event, ref, why(r), code))

# ---- AC2: the plan job, run against a real git repository and stub skopeo ----
M_PROD, M_FIPS = b'{"schemaVersion":2,"mediaType":"x"}', b'{"schemaVersion":2,"mediaType":"y"}\n\n'
def plan_case(st, tags, prod=True, fips=True):
    s = scene(); cwd = s["cwd"]
    git(cwd, "init", "-q")
    open(os.path.join(cwd, "VERSION"), "w").write("0.4.0\n")
    git(cwd, "add", "VERSION"); git(cwd, "commit", "-q", "-m", "c")
    for t in tags: git(cwd, "tag", t)
    commit = git(cwd, "rev-parse", "HEAD")
    if prod: manifest(s, CAND + ":0.4.0-gabc1234", M_PROD)
    if fips: manifest(s, CAND + ":0.4.0-gabc1234-fips", M_FIPS)
    r = go(st, s, {"COMMIT": commit, "GH_TOKEN": "tok"}, {"GITHUB_OUTPUT": s["out"]})
    got = {}
    if os.path.exists(s["out"]):
        for ln in open(s["out"]).read().splitlines():
            k, _, v = ln.partition("="); got[k] = v
    return r, s, commit, got
def ac2():
    P = J("plan")
    st = need("plan", "name the candidate", "AC2 plan")
    if st is None: return
    keys = ["candidate", "candidate_fips", "commit", "digest", "digest_fips", "release_branch", "tag", "version"]
    outs = P.get("outputs") or {}
    if sorted(outs) != keys: B("AC2 outputs", "plan outputs are %s, want %s" % (sorted(outs), keys))
    for k, v in outs.items():
        if v != "${{ steps.%s.outputs.%s }}" % (st.get("id"), k): B("AC2 outputs", "%s is wired to %s" % (k, v))
    good = "0.4.0-gabc1234"
    r, s, commit, got = plan_case(st, [good, "v0.3.0"])
    if r.returncode != 0: B("AC2 plan", "a commit with one candidate tag: " + why(r)); return
    want = {"commit": commit, "version": "0.4.0", "release_branch": "release/v0.4", "tag": good,
            "candidate": CAND + ":" + good, "candidate_fips": CAND + ":" + good + "-fips",
            "digest": "sha256:" + hashlib.sha256(M_PROD).hexdigest(),
            "digest_fips": "sha256:" + hashlib.sha256(M_FIPS).hexdigest()}
    if got != want: B("AC2 digest", "outputs are %s, want %s" % (got, want))
    refs = sorted(c["args"][-1] for c in calls(s, "skopeo") if c["args"][:1] == ["inspect"])
    if refs != sorted("docker://" + want[k] for k in ("candidate", "candidate_fips")) \
            or len(calls(s, "skopeo")) != 2 or any("--raw" not in c["args"] for c in calls(s, "skopeo")):
        B("AC2 inspect", "want one raw inspect of each candidate and nothing else, saw %s" % refs)
    code = [ln for ln in str(st.get("run", "")).splitlines() if not ln.strip().startswith("#")]
    if sum("skopeo inspect" in ln for ln in code) != 2 or any("${!" in ln for ln in code):
        B("AC2 inspect", "the step must hold two plain skopeo inspect calls, with no ${!name} indirection")
    for name, tags, kw in (("no tag", ["v0.3.0"], {}), ("two tags", [good, "0.4.0-gdef5678"], {}),
                           ("missing production candidate", [good], {"prod": False}),
                           ("missing fips candidate", [good], {"fips": False})):
        r = plan_case(st, tags, **kw)[0]
        if r.returncode != 1:
            B("AC2 " + ("missing" if "missing" in name else name), "%s must exit 1, got %s" % (name, why(r)))

# ---- AC3 and AC8: the acceptance matrix, and the step that takes both candidates ----
def candidates(jn, ac, want_needs, want_if):
    A = J(jn)
    mx = {"suite": ["gradle", "maven", "egress", "k8s"], "os": ["ubuntu-24.04", "ubuntu-24.04-arm"]}
    have = (A.get("strategy") or {}).get("matrix")
    if have != mx: B(ac + " matrix", "matrix is %s" % have)
    if A.get("runs-on") != "${{ matrix.os }}": B(ac + " runs-on", "runs-on is %s" % A.get("runs-on"))
    if sorted(needs(A)) != sorted(want_needs): B(ac + " needs", "needs are %s, want %s" % (needs(A), want_needs))
    if cond(A) != want_if: B(ac + " if", "condition is %s, want %s" % (cond(A), want_if))
    if A.get("permissions") != {"contents": "read", "packages": "read"}:
        B(ac + " permissions", "permissions are %s" % A.get("permissions"))
    co = next((x for x in steps(A) if str(x.get("uses", "")).startswith("actions/checkout@")), None)
    cw = (co.get("with") or {}) if co else {}
    if co is None or cw.get("ref") != plan_out("commit") or cw.get("persist-credentials") != "false":
        B(ac + " checkout ref", "the job needs a checkout of the promoted commit (ref %s) with persist-credentials "
          "false, so a release branch's candidate is tested with that release's own scripts: %s"
          % (plan_out("commit"), cw))
    if "bin/check-acceptance.sh" not in run(A): B(ac + " check-acceptance", "bin/check-acceptance.sh is not run")
    for t in ("go test", "pytest", "npm test", "persona-uat.py", "make test", "bats "):
        if t in run(A): B(ac + " other test", "runs " + t)
    st = need(jn, "take both candidates", ac + " copy")
    if st is None: return
    e = st.get("env") or {}
    for k, o in (("CANDIDATE", "candidate"), ("CANDIDATE_FIPS", "candidate_fips"), ("DIGEST", "digest"),
                 ("DIGEST_FIPS", "digest_fips")):
        if e.get(k) != plan_out(o): B(ac + " env", "%s is %s, want the plan's %s" % (k, e.get(k), o))
    s = scene()
    r = go(st, s, {"CANDIDATE": CAND + ":0.4.0-gaaa", "CANDIDATE_FIPS": CAND + ":0.4.0-gaaa-fips", "DIGEST": DG,
                   "DIGEST_FIPS": DGF, "GH_TOKEN": "tok"})
    if r.returncode != 0: B(ac + " copy", why(r)); return
    sk = [c["args"] for c in calls(s, "skopeo")]
    got = {a[-1]: a[-2] for a in sk if a[:1] == ["copy"]}
    want = {"oci:images/production": "docker://%s@%s" % (CAND, DG), "oci:images/fips": "docker://%s@%s" % (CAND, DGF)}
    if len(sk) != 2 or got != want: B(ac + " copy", "copies are %s, want %s" % (got, want))
    if any("--all" not in a for a in sk): B(ac + " copy", "a copy lacks --all (every architecture)")
    try:
        dj = json.load(open(os.path.join(s["cwd"], "digests.json")))
    except (OSError, ValueError):
        dj = None
    if dj != {"image-production": DG, "image-fips": DGF}: B(ac + " digests file", "digests.json is %s" % dj)
def ac3():
    candidates("acceptance", "AC3", ["plan"], "github.event_name == 'workflow_dispatch'")

# ---- AC4: the cut job; the pull request step is run against a stub of the GitHub API ----
D, E = "d" * 40, "e" * 40
def cut_case(st, bump, dev, branch=None, pr=False):
    nxt = {"minor": "0.5.0", "major": "1.0.0"}[bump]; br = "feature/version-" + nxt
    state = {"branches": {"develop": {"sha": D, "version": dev + "\n"}}, "version_at": {D: dev + "\n"}}
    if branch: state["branches"][br] = {"sha": E, "version": branch + "\n"}
    if pr: state["prs"] = [{"number": 7, "head": br, "base": "develop"}]
    s = scene(state)
    r = go(st, s, {"GH_TOKEN": "tok", "REPO": "fosterstack/cache", "BUMP": bump, "VERSION": "0.4.0",
                   "RELEASE": "release/v0.4"})
    return r, s, nxt, br
def pr_text(s, c):
    body = c["body"]
    if body is None and c["body_file"]:
        try: body = open(os.path.join(s["cwd"], c["body_file"])).read()
        except OSError: body = None
    return c["title"], body
def ac4():
    C = J("cut")
    if "acceptance" not in needs(C) or "plan" not in needs(C): B("AC4 needs", "cut needs %s" % needs(C))
    if cond(C) != "github.event_name == 'workflow_dispatch'": B("AC4 if", "cut runs on %s" % cond(C))
    if C.get("permissions") != {"contents": "read"}: B("AC4 permissions", "cut has %s" % C.get("permissions"))
    if envname(C) != "agent": B("AC4 environment", "environment is %s" % envname(C))
    app = [x for x in steps(C) if str(x.get("uses", "")).startswith("actions/create-github-app-token@")]
    if len(app) != 1:
        B("AC4 app token", "need exactly one actions/create-github-app-token step, found %d" % len(app))
    else:
        w = app[0].get("with") or {}
        if w.get("app-id") != "${{ secrets.AUDITOR_APP_ID }}" \
                or w.get("private-key") != "${{ secrets.AUDITOR_APP_PRIVATE_KEY }}":
            B("AC4 app token secrets", "app-id and private-key are not the auditor App's secrets")
        grants = {k: v for k, v in w.items() if k.startswith("permission-")}
        if grants != {"permission-contents": "write", "permission-pull-requests": "write"}:
            B("AC4 app token scope", "grants are %s" % grants)
        for x in steps(C):
            tok = (x.get("env") or {}).get("GH_TOKEN")
            if tok is not None and tok != "${{ steps.%s.outputs.token }}" % app[0].get("id"):
                B("AC4 token", "a cut step has GH_TOKEN %s, not the App token" % tok)
    if "github.token" in text(C) or "GITHUB_TOKEN" in text(C): B("AC4 token", "cut names the workflow's own token")
    for t in ("pr merge", "--auto", "enablePullRequestAutoMerge", "auto_merge", "git merge", "/merge"):
        if t in run(C): B("AC4 merge", "cut merges or arms auto-merge: " + t)
    st = need("cut", "open the pull request", "AC4 pr")
    if st is None: return
    api = "repos/fosterstack/cache/"
    for bump in ("minor", "major"):
        r, s, nxt, br = cut_case(st, bump, {"minor": "0.5.0", "major": "1.0.0"}[bump])
        if r.returncode != 0 or writes(s):
            B("AC4 pr (a) already bumped", "%s: %s, writes %s" % (bump, why(r), [label(c) for c in writes(s)]))
        r, s, nxt, br = cut_case(st, bump, "0.4.0")
        w = writes(s)
        order = ["POST " + api + "git/refs", "PUT " + api + "contents/VERSION", "pr create"]
        if r.returncode != 0 or [label(c) for c in w] != order:
            B("AC4 pr (b) first run", "%s: %s, writes %s" % (bump, why(r), [label(c) for c in w])); continue
        if w[0]["fields"] != {"ref": "refs/heads/" + br, "sha": D}:
            B("AC4 pr (b) branch", "the branch is made with %s, want %s at develop's head" % (w[0]["fields"], br))
        if w[1]["fields"].get("branch") != br or base64.b64decode(w[1]["fields"]["content"]).decode().strip() != nxt:
            B("AC4 pr (b) VERSION", "the commit is %s, want VERSION %s on %s" % (w[1]["fields"].get("branch"), nxt, br))
        if (w[2]["head"], w[2]["base"]) != (br, "develop"):
            B("AC4 pr (b) pull request", "head %s base %s" % (w[2]["head"], w[2]["base"]))
        title, body = pr_text(s, w[2])
        if not title or body is None or len(body.splitlines()) > 10 or len(title.splitlines()) > 1:
            B("AC4 pr body", "title %r and body %r" % (title, body))
    r, s, nxt, br = cut_case(st, "minor", "0.4.0", branch="0.5.0", pr=True)
    if r.returncode != 0 or writes(s): B("AC4 pr (c) rerun", "%s, writes %s" % (why(r), [label(c) for c in writes(s)]))
    r, s, nxt, br = cut_case(st, "minor", "0.4.0", branch="0.4.0")
    w = writes(s)
    if r.returncode != 0 or [label(c) for c in w] != ["PUT " + api + "contents/VERSION", "pr create"]:
        B("AC4 pr (d) branch without commit", "%s, writes %s" % (why(r), [label(c) for c in w]))

# ---- AC6: the personas job ----
RC_ENV = {k: "${{ secrets.%s }}" % k for k in (
    "PERSONA_UAT_MODEL", "PERSONA_UAT_COMPLIANCE_MODEL", "ANTHROPIC_FEDERATION_RULE_ID", "ANTHROPIC_ORGANIZATION_ID",
    "ANTHROPIC_SERVICE_ACCOUNT_ID", "ANTHROPIC_WORKSPACE_ID")}
RC_ENV.update({"PERSONA_UAT_TOKEN_BUDGET": "${{ vars.PERSONA_UAT_TOKEN_BUDGET }}",
               "ANTHROPIC_IDENTITY_TOKEN_FILE": "${{ runner.temp }}/anthropic-identity-token"})
RC_RUN = 'python3 bin/persona-uat.py --mode rc --image "$PERSONA_UAT_IMAGE" --repo . --out persona-uat-out ' \
         '--tools bin/persona-uat-tools.json --recipient bin/persona-uat-recipient.pem ' \
         '--agent "python3 bin/persona-uat-agent.py" --allow-listen 5000'
def ac6():
    E = J("personas")
    want = "!cancelled() && needs.plan.result == 'success' && vars.PERSONA_UAT_ENABLED == 'true' && " \
           "(github.event_name == 'workflow_run' || needs.cut.result == 'success')"
    if cond(E) != want: B("AC6 gate", "personas runs on %s" % cond(E))
    if envname(E) != "persona-uat": B("AC6 environment", "environment is %s" % envname(E))
    if E.get("runs-on") != "ubuntu-24.04": B("AC6 runner", "runs-on is %s" % E.get("runs-on"))
    if "plan" not in needs(E) or "cut" not in needs(E): B("AC6 needs", "personas needs %s" % needs(E))
    if (E.get("permissions") or {}).get("id-token") != "write": B("AC6 id-token", "personas lacks id-token write")
    reg = (E.get("services") or {}).get("registry") or {}
    if str(reg.get("image", "")).split("@")[0] != "registry:2":
        B("AC6 registry service", "image is %s" % reg.get("image"))
    if not reg.get("ports") or any(not str(p).startswith("127.0.0.1:") for p in reg["ports"]):
        B("AC6 loopback", "registry ports are %s, not on 127.0.0.1" % reg.get("ports"))
    co = next((x for x in steps(E) if str(x.get("uses", "")).startswith("actions/checkout@")), None)
    if co is None or (co.get("with") or {}).get("ref") not in (
            "${{ github.event.workflow_run.head_sha || needs.plan.outputs.commit }}", plan_out("commit")):
        B("AC6 checkout ref", "personas does not check out the run's commit")
    if "crane" in text(E).lower(): B("AC6 crane", "personas uses crane")
    for x in steps(E):
        if "upload-artifact" in str(x.get("uses")) and (x.get("with") or {}).get("path") != "persona-uat-out/*.cms":
            B("AC6 uploads", "an upload other than the encrypted reports")
    ps = [x for x in steps(E) if "persona-uat.py" in str(x.get("run")) and "--mode rc" in str(x.get("run"))]
    pe = (ps[0].get("env") or {}) if ps else {}
    if len(ps) != 1 or " ".join(str(ps[0]["run"]).replace("\\\n", " ").split()) != RC_RUN \
            or {k: v for k, v in pe.items() if k != "PERSONA_UAT_IMAGE"} != RC_ENV \
            or "PERSONA_UAT_IMAGE" not in pe or not str(pe["PERSONA_UAT_IMAGE"]).startswith("localhost:5000/"):
        B("AC6 persona run", "bin/persona-uat.py is not run in rc mode with the rc env and command")
    for t in ("getIDToken", "mint-identity", "remove-identity", "anthropic-identity-token"):
        if t not in text(E): B("AC6 identity token", "the identity token step %s is missing" % t)
    st = need("personas", "put the candidate", "AC6 copy")
    if st is None: return
    e = st.get("env") or {}
    for k, o in (("CANDIDATE", "candidate"), ("DIGEST", "digest")):
        if e.get(k) != plan_out(o): B("AC6 env", "%s is %s, want the plan's %s" % (k, e.get(k), o))
    s = scene()
    r = go(st, s, {"CANDIDATE": CAND + ":0.4.0-gaaa", "DIGEST": DG, "GH_TOKEN": "tok"})
    sk = [c["args"] for c in calls(s, "skopeo")]
    if r.returncode != 0: B("AC6 copy", why(r))
    elif len(sk) != 1 or sk[0][:1] != ["copy"] or "--all" not in sk[0] \
            or sk[0][-2:] != ["docker://%s@%s" % (CAND, DG), "docker://localhost:5000/cache:rc"]:
        B("AC6 copy", "want one skopeo copy --all by digest into the local registry and no other call, saw %s" % sk)

# ---- AC7: permissions, no install, no build, no performance test, the concurrency group ----
PIPS = ("/".join((".github", "agent", "pip-requirements.txt")), "bin/persona-uat-requirements.txt")
def ac7():
    if d.get("permissions") != {"contents": "read"}: B("AC7 workflow permissions", "are %s" % d.get("permissions"))
    for jn, j in jobs.items():
        for x in steps(j):
            u = str(x.get("uses", ""))
            if "setup-" in u or "install" in u: B("AC7 install", "%s: %s installs a tool" % (jn, u))
        for ln in run(j).lower().splitlines():
            # a command of the runner: the word starts a command, not text inside a quoted container command
            for sep in ("&&", ";", "|", "$("): ln = ln.replace(sep, "\n")
            for piece in ln.split("\n"):
                cmd = piece.strip().removeprefix("sudo ").removeprefix("gh ")
                for t in ("curl", "wget", "apt-get", "apt install", "npm install", "go install", "brew install",
                          "extension install"):
                    if cmd == t or cmd.startswith(t + " "):
                        B("AC7 install", "%s downloads or installs: %s" % (jn, piece.strip()))
        for ln in run(j).replace("\\\n", " ").splitlines():
            if "pip install" in ln or "pip3 install" in ln:
                w = ln.split()
                if not (ln.strip().startswith("python3 -m pip install ") and "--require-hashes" in w
                        and "--only-binary=:all:" in w and w[-2] == "-r" and w[-1] in PIPS):
                    B("AC7 install", "%s: a pip install other than the hash-pinned requirements: %s" % (jn, ln.strip()))
        r = run(j).lower()
        for t in ("docker build", "docker buildx", "go build", "apko", "melange", "bin/build.sh"):
            if t in r: B("AC7 build", "%s builds: %s" % (jn, t))
        names = " ".join(str(x.get("name", "")).lower() for x in steps(j)) + " " + r
        for t in ("performance", "benchmark", "perf test", "perf-test", "perftest", "load test", "loadtest"):
            if t in names: B("AC7 performance", "%s names a performance test: %s" % (jn, t))
        if "permissions" not in j: B("AC7 job permissions", jn + " states no permissions")
        elif jn != "personas" and "id-token" in (j.get("permissions") or {}): B("AC7 id-token", jn + " holds id-token")
        if "concurrency" in j: B("AC7 concurrency", jn + " has its own concurrency")
    cc = d.get("concurrency") or {}
    if cc.get("group") != "promote-${{ github.event.workflow_run.head_branch || 'develop' }}" \
            or cc.get("cancel-in-progress") != "false":
        B("AC7 concurrency", "top-level concurrency is %s" % cc)

# ---- AC8: the acceptance tests again on a release branch's new candidate ----
def ac8():
    candidates("acceptance-release", "AC8", ["plan", "personas"],
               "github.event_name == 'workflow_run' && needs.personas.result == 'success'")

# ---- AC9: the cleanup job: its step runs with stub gh and no git repository ----
PKG, RP = "orgs/fosterstack/packages/container/cache-candidates/versions", "repos/fosterstack/cache/"
GETS = {RP + "git/matching-refs/tags", RP + "git/ref/heads/develop", RP + "git/matching-refs/heads/release",
        RP + "git/matching-refs/heads/hotfix", RP + "actions/workflows/promote.yml/runs", PKG}
def T(c, v="0.4.0", fips=False): return "%s-g%s%s" % (v, c * 12, "-fips" if fips else "")
def dg(i): return "sha256:%064x" % i
def cleanup_case(st, branches, tags, versions, fail_tags=(), fail_versions=(), runs=(), no_manifest=()):
    """branches and tags map a name to one hex digit, the commit sha being that digit 40 times; versions are
    (id, tags) or (id, tags, ids of the platform versions its image index names); a version's name is dg(id); runs are
    (status, hex digit) or (status, head digit, titled digit) of Promote runs: head_sha is the first digit 40 times and
    display_title is "Promote " and the last digit 40 times (the run name, the commit the plan job promotes); every
    tagged version is an image index, so it gets a manifest fixture, except the ids of no_manifest"""
    vs = [(v + ([],))[:3] for v in versions]
    s = scene({"branches": {b: {"sha": c * 40, "version": ""} for b, c in branches.items()},
               "tags": {t: c * 40 for t, c in tags.items()}, "fail_delete": list(fail_tags),
               "fail_versions": list(fail_versions),
               "runs": [{"status": x[0], "head_sha": x[1] * 40, "display_title": "Promote " + x[-1] * 40}
                        for x in runs],
               "versions": [{"id": i, "name": dg(i), "metadata": {"container": {"tags": t}}} for i, t, _ in vs]})
    for i, t, kids in vs:
        if t and i not in no_manifest:
            manifest(s, CAND + "@" + dg(i), json.dumps({"manifests": [{"digest": dg(k)} for k in kids]}).encode())
    return go(st, s, {"REPO": "fosterstack/cache", "GH_TOKEN": "tok"}), s
def idseq(s):
    return [int(c["path"].rsplit("/", 1)[1]) for c in writes(s)
            if c["method"] == "DELETE" and "/versions/" in c["path"]]
def deleted(s):
    out = {"tags": [], "ids": sorted(idseq(s))}
    for c in writes(s):
        if c["method"] == "DELETE" and "/git/refs/tags/" in c["path"]:
            out["tags"].append(c["path"].split("/tags/", 1)[1])
    out["tags"].sort()
    return out
def cl_check(name, r, s, tags=None, ids=None, before=()):
    """tags and ids None: the run need only be clean; otherwise it must end 0 and delete exactly these, and each
    (child, index) of before in that order"""
    if os.path.exists(s["log"] + ".git"): B("AC9 git", "%s: the step ran git" % name)
    if pushed(s): B("AC9 push", "%s: the step ran git push: tags go only through gh" % name)
    other = [label(c) for c in calls(s, "gh") if not (
        (c.get("method") == "GET" and c["path"].rstrip("/") in GETS)
        or (c.get("method") == "DELETE" and c["path"].startswith((RP + "git/refs/tags/", PKG + "/"))))]
    if other: B("AC9 calls", "%s: calls other than the allowed ones: %s" % (name, other))
    sk = [c["args"] for c in calls(s, "skopeo")]
    odd = [a for a in sk if a[:2] != ["inspect", "--raw"] or not a[-1].startswith("docker://%s@sha256:" % CAND)]
    if odd: B("AC9 calls", "%s: skopeo calls other than inspect --raw of an index by digest: %s" % (name, odd))
    if tags is None: return
    if r.returncode != 0: B("AC9 run", "%s: %s" % (name, why(r))); return
    got = deleted(s)
    if got["tags"] != sorted(tags): B("AC9 tags", "%s: deleted tags %s, want %s" % (name, got["tags"], sorted(tags)))
    if got["ids"] != sorted(ids):
        B("AC9 versions", "%s: deleted versions %s, want %s" % (name, got["ids"], sorted(ids)))
    seq = idseq(s)
    for ch, ix in before:
        if ch in seq and ix in seq and seq.index(ch) > seq.index(ix):
            B("AC9 order", "%s: version %d (platform) must go before its index %d: order %s" % (name, ch, ix, seq))
def ac9():
    CL = J("cleanup")
    if sorted(needs(CL)) != ["acceptance-release", "personas"]: B("AC9 needs", "cleanup needs %s" % needs(CL))
    want = "!cancelled() && (needs.acceptance-release.result == 'success' || " \
           "(github.event_name == 'workflow_dispatch' && needs.personas.result == 'success'))"
    if cond(CL) != want: B("AC9 if", "cleanup runs on %s" % cond(CL))
    if d.get("run-name") != "Promote ${{ github.event.workflow_run.head_sha || github.sha }}":
        B("AC9 run-name", "the run name is %s" % d.get("run-name"))
    if not any((x.get("env") or {}).get("COMMIT") == "${{ github.event.workflow_run.head_sha || github.sha }}"
               for x in steps(J("plan"))):
        B("AC9 run-name", "the run name is not the commit the plan job promotes")
    if CL.get("permissions") != {"actions": "read", "contents": "write", "packages": "write"}:
        B("AC9 permissions", "cleanup has %s" % CL.get("permissions"))
    if any(str(x.get("uses", "")).startswith("actions/checkout@") for x in steps(CL)):
        B("AC9 checkout", "cleanup checks out the repository: it needs no clone")
    st = need("cleanup", "delete the CI tags", "AC9 tags")
    if st is None: return
    if sorted(st.get("env") or {}) != ["GH_TOKEN", "REPO"]:
        B("AC9 env", "the step's env is %s, want REPO and GH_TOKEN only" % sorted(st.get("env") or {}))
    a, b, c, d_, e_, f_, old, ft = "a", "b", "c", "d", "e", "f", T("b", "0.3.0"), T("a", "0.0.0")
    # 1: a feature branch's tag, reachable from nothing, goes with its two versions; develop's stays
    r, s = cleanup_case(st, {"develop": d_}, {T(d_): d_, ft: a},
                        [(1, [T(d_)]), (2, [T(d_, fips=True)]), (3, [ft]), (4, [T(a, "0.0.0", True)])])
    cl_check("feature tag", r, s, [ft], [3, 4])
    # 2: a pending release branch keeps its tag and versions, an older CI tag goes
    r, s = cleanup_case(st, {"develop": d_, "release/v0.4": e_}, {T(d_): d_, T(e_): e_, old: b},
                        [(1, [T(d_)]), (2, [T(d_, fips=True)]), (3, [T(e_)]), (4, [T(e_, fips=True)]),
                         (5, [old]), (6, [T(b, "0.3.0", True)])])
    cl_check("release head", r, s, [old], [5, 6])
    # 3: an open hotfix branch's head keeps its tag and versions
    r, s = cleanup_case(st, {"develop": d_, "hotfix/x": f_}, {T(d_): d_, T(f_, "0.3.1"): f_, old: b},
                        [(1, [T(d_)]), (2, [T(f_, "0.3.1")]), (3, [T(f_, "0.3.1", True)]), (4, [old]),
                         (5, [T(b, "0.3.0", True)])])
    cl_check("hotfix head", r, s, [old], [4, 5])
    # 4: the package step failed after the tags went: the run fails; the rerun deletes exactly what is left
    r, s = cleanup_case(st, {"develop": d_}, {T(d_): d_, ft: a, old: b},
                        [(1, [T(d_)]), (2, [T(d_, fips=True)]), (3, [ft]), (4, [T(a, "0.0.0", True)]), (5, [old])],
                        fail_versions=[4])
    cl_check("failed version delete", r, s)
    if r.returncode == 0: B("AC9 failed delete (version)", "a package version gh cannot delete did not fail the step")
    left = json.load(open(s["state"]))
    left.update({"tags": {T(d_): d_ * 40}, "fail_versions": []}); json.dump(left, open(s["state"], "w"))
    s["log"] = s["log"] + ".2"; open(s["log"], "w").close()
    r = go(st, s, {"REPO": "fosterstack/cache", "GH_TOKEN": "tok"})
    cl_check("rerun after the package failure", r, s, [], [v["id"] for v in left["versions"] if v["id"] in (3, 4, 5)])
    # 5: the develop head with its package pushed and no git tag yet keeps its versions
    r, s = cleanup_case(st, {"develop": d_}, {old: b},
                        [(1, [T(d_)]), (2, [T(d_, fips=True)]), (3, [old]), (4, [T(b, "0.3.0", True)])])
    cl_check("develop head without a tag", r, s, [old], [3, 4])
    # 6: a mixed scene, its rerun with nothing left, and a tag gh refuses to delete
    # platform versions: 20 and 25 are named by doomed indexes 3 and 4 (25 by both), 21 by doomed 12, 26 by doomed 5,
    # 22 by kept 1 and doomed 5 (stays), 28 by kept 8 and doomed 12 (stays), 27 is named but already gone, 29 and 7
    # are untagged and named by none (never touched)
    def mixed(**kw):
        return cleanup_case(st, {"develop": d_, "release/v0.4": e_, "hotfix/x": f_},
            {T(d_): d_, T(e_): e_, T(f_, "0.3.1"): f_, ft: a, old: b, T(c): c, "v0.3.0": b, "1.2-gate": d_, "0.3.9": b},
            [(1, [T(d_)], [22]), (2, [T(d_, fips=True)]), (3, [ft], [20, 25]), (4, [T(a, "0.0.0", True)], [25]),
             (5, [old, T(b, "0.3.0", True)], [22, 26, 27]), (6, ["v0.3.0"]), (7, []), (8, [T(d_), old], [28]),
             (9, [old, "v0.3.0"]), (10, [T(e_)]), (11, [T(f_, "0.3.1", True)]), (12, [T(c)], [21, 28]),
             (13, ["1.2-gate"]), (14, ["0.2.0-g" + "9" * 12]), (15, [old, "1.2-gate"]),
             (20, []), (21, []), (22, []), (25, []), (26, []), (28, []), (29, [])], **kw)
    r, s = mixed()
    cl_check("mixed scene", r, s, sorted([ft, old, T(c)]), [3, 4, 5, 12, 14, 20, 21, 25, 26],
             [(20, 3), (25, 3), (26, 5), (21, 12)])
    s["log"] = s["log"] + ".2"; open(s["log"], "w").close()
    r = go(st, s, {"REPO": "fosterstack/cache", "GH_TOKEN": "tok"})
    cl_check("rerun with nothing left", r, s, [], [])
    r, s = mixed(fail_tags=[ft])
    cl_check("failed tag delete", r, s)
    if r.returncode == 0: B("AC9 failed delete (tag)", "a tag gh cannot delete did not fail the step")
    # 7: a rerun after an index went and left its platform versions: nothing names them any more, so they stay
    r, s = cleanup_case(st, {"develop": d_}, {T(d_): d_}, [(1, [T(d_)]), (20, []), (21, [])])
    cl_check("orphans nothing names", r, s, [], [])
    # 8: a Promote run still going keeps the tag and versions of its commit, though no branch is there; completed,
    # they go
    nine = T("9")
    for status in ("in_progress", "queued"):
        r, s = cleanup_case(st, {"develop": d_}, {T(d_): d_, nine: "9"},
                            [(1, [T(d_)]), (2, [nine], [40]), (3, [T("9", fips=True)]), (40, [])],
                            runs=[(status, "9"), ("completed", "8")])
        cl_check("run " + status, r, s, [], [])
    r, s = cleanup_case(st, {"develop": d_}, {T(d_): d_, nine: "9"},
                        [(1, [T(d_)]), (2, [nine], [40]), (3, [T("9", fips=True)]), (40, [])],
                        runs=[("completed", "9")])
    cl_check("run completed", r, s, [nine], [2, 3, 40], [(40, 2)])
    # 9: the commit a run promotes is its title, not its head_sha (a workflow_run run's head_sha is develop's head,
    # its title names the release commit): the titled commit is kept whole
    r, s = cleanup_case(st, {"develop": d_}, {T(d_): d_, nine: "9"},
                        [(1, [T(d_)]), (2, [nine], [40]), (3, [T("9", fips=True)]), (40, [])],
                        runs=[("in_progress", d_, "9")])
    cl_check("run titled with another commit", r, s, [], [])
    # 10: a doomed index whose platform lookup fails fails the step and deletes nothing of it
    r, s = cleanup_case(st, {"develop": d_}, {T(d_): d_},
                        [(1, [T(d_)]), (3, [ft], [20]), (20, [])], no_manifest=[3])
    if r.returncode == 0: B("AC9 failed lookup", "a doomed index whose platforms cannot be read did not fail the step")
    got = deleted(s)
    if got["ids"] or got["tags"]: B("AC9 failed lookup", "deleted %s though the lookup failed" % got)

for f in (ac1, ac2, ac3, ac4, ac6, ac7, ac8, ac9):
    if only and f.__name__ != only: continue
    try: f()
    except Exception as ex: B(f.__name__.upper() + " crashed", repr(ex)[:150])
shutil.rmtree(tmp, ignore_errors=True)
print("; ".join(bad) or "ok")
sys.exit(1 if bad else 0)
PY
}

# a correct cleanup step, small and plain; the AC9 mutations are edits of it, so they do not depend on the real
# step's text
REFSTEP=$(cat <<'SH'
package=orgs/fosterstack/packages/container/cache-candidates/versions
reg=ghcr.io/fosterstack/cache-candidates
dev=$(gh api "repos/${REPO}/git/ref/heads/develop" --jq .object.sha)
kept=$({ echo "$dev"
  for p in release/ hotfix/; do
    gh api --paginate "repos/${REPO}/git/matching-refs/heads/${p}" --jq '.[].object.sha'
  done
  gh api --paginate "repos/${REPO}/actions/workflows/promote.yml/runs" \
    --jq '.workflow_runs[] | select(.status != "completed") | .display_title | ltrimstr("Promote ")'
} | cut -c1-12)
is_kept() { grep -qx "$1" <<<"$kept"; }
for t in $(gh api --paginate "repos/${REPO}/git/matching-refs/tags" --jq '.[].ref | ltrimstr("refs/tags/")'); do
  case $t in
    [0-9]*.[0-9]*.[0-9]*-g????????????) is_kept "${t##*-g}" || gh api -X DELETE "repos/${REPO}/git/refs/tags/${t}";;
  esac
done
versions=$(gh api --paginate "$package" --jq '.[] | "\(.id) \(.name) \(.metadata.container.tags | join(" "))"')
children() {
  skopeo inspect --raw --creds "${GITHUB_ACTOR}:${GH_TOKEN}" "docker://$reg@$1" | jq -r '.manifests[]?.digest'
}
safe="" doomed=""
while read -r id name tags; do
  [ -n "$tags" ] || continue
  del=1
  for t in $tags; do
    c=${t%-fips}
    case $c in
      [0-9]*.[0-9]*.[0-9]*-g????????????) is_kept "${c##*-g}" && del=0;;
      *) del=0;;
    esac
  done
  if [ $del = 1 ]; then doomed+="$id $name"$'\n'; else safe+="$(children "$name")"$'\n'; fi
done <<<"$versions"
while read -r id name; do
  [ -n "$id" ] || continue
  kids=$(children "$name")
  for c in $kids; do
    grep -qxF "$c" <<<"$safe" && continue
    cid=$(awk -v n="$c" '$2 == n && NF == 2 { print $1 }' <<<"$versions")
    [ -z "$cid" ] || gh api -X DELETE "$package/$cid"
    safe+="$c"$'\n'
  done
  gh api -X DELETE "$package/$id"
done <<<"$doomed"
SH
)
export REFSTEP

mutfail() { echo "FAIL $1: the mutation did not apply ($(tail -n1 "$work/$1.err"))"; }
# run_case <name> <want: ok or a tag> <edit: python over d and the jobs, empty for the workflow as it is>; prints
# one PASS or FAIL line
run_case() {
  local name=$1 want=$2 edit=$3 f="$work/$1.yml" out got only=""
  if [ -z "$edit" ]; then cp "$real" "$f" 2>/dev/null || cp /dev/null "$f.none"
  elif [ ! -f "$real" ]; then echo "FAIL $name: no promote.yml to mutate"; return
  else
    cp "$real" "$f"
    python3 - "$f" "$edit" 2>"$work/$name.err" <<'PY' || { mutfail "$name"; return; }
import os, sys, yaml
p, edit = sys.argv[1:3]
Q = chr(39)
def suball(o, old, new, opt=False):
    hits = [0]
    def walk(x):
        if isinstance(x, dict):
            for k in x: x[k] = walk(x[k])
        elif isinstance(x, list):
            for i, v in enumerate(x): x[i] = walk(v)
        elif isinstance(x, str) and old in x:
            hits[0] += 1; return x.replace(old, new)
        return x
    walk(o)
    if not hits[0] and not opt: raise SystemExit("matched nothing: " + old)
def dropval(o, v):
    if isinstance(o, dict):
        for x in o.values(): dropval(x, v)
    elif isinstance(o, list):
        o[:] = [x for x in o if x != v]
        for x in o: dropval(x, v)
stp = lambda j, t: next(x for x in j["steps"] if t in str(x))
d = yaml.load(open(p), Loader=yaml.BaseLoader)
PL, A, CU, PE, AR, CL = (d["jobs"][n] for n in
                         ("plan", "acceptance", "cut", "personas", "acceptance-release", "cleanup"))
def refstep(*pairs, add=""):
    """the cleanup job as the English rules it, its step a reference script (REFSTEP) with each (old, new) edit
    applied once"""
    r = os.environ["REFSTEP"]
    for o, n in pairs:
        assert o in r, o
        r = r.replace(o, n, 1)
    CL["steps"] = [{"name": "delete the CI tags", "run": r + add,
                    "env": {"REPO": "${{ github.repository }}", "GH_TOKEN": "${{ github.token }}"}}]
exec(edit)
yaml.safe_dump(d, open(p, "w"), sort_keys=False, width=100000)
PY
  fi
  # a tagged mutation is judged by its own AC's function only
  [ "$want" != ok ] && only=$(tr 'A-Z' 'a-z' <<<"${want%% *}")
  if out=$(judge "$f" "$only"); then got=ok; else got=bad; fi
  if { [ "$want" = ok ] && [ "$got" = ok ]; } || { [ "$want" != ok ] && [ "$got" = bad ] && [[ "$out" == *"$want"* ]]; }
  then echo "PASS $name -> $got (${out:0:150})"
  else echo "FAIL $name -> $got, want $want (${out:0:400})"; fi
}
# a mutation with the same shape: m <name> <tag> <python over d>
m() { case_ "$1" "$2" <<<"$3"; }
# cases run in parallel (the judge is mostly waiting on subprocesses); results are printed in order at the end
ncase=0
case_() {
  local edit; edit=$(cat); ncase=$((ncase+1))
  while [ "$(jobs -rp | wc -l)" -ge 8 ]; do wait -n; done
  run_case "$1" "$2" "$edit" > "$work/res.$ncase" &
}

case_ real ok </dev/null
# AC1
m schedule-trigger        "AC1 triggers"          'd["on"]["schedule"] = [{"cron": "0 5 * * *"}]'
m push-trigger            "AC1 triggers"          'd["on"]["push"] = {}'
m pull_request-trigger    "AC1 triggers"          'd["on"]["pull_request"] = {}'
m bump-option-patch "AC1 bump input" \
  'd["on"]["workflow_dispatch"]["inputs"]["bump"]["options"].append("patch")'
m bump-option-major-gone "AC1 bump input" \
  'd["on"]["workflow_dispatch"]["inputs"]["bump"]["options"].remove("major")'
m bump-not-required       "AC1 bump input"        'd["on"]["workflow_dispatch"]["inputs"]["bump"]["required"] = "false"'
m bump-extra-input        "AC1 bump input"        'd["on"]["workflow_dispatch"]["inputs"]["other"] = {"type": "string"}'
m workflow-run-any-branch "AC1 workflow_run"      'd["on"]["workflow_run"]["branches"] = ["**"]'
m workflow-run-other-wf   "AC1 workflow_run"      'd["on"]["workflow_run"]["workflows"] = ["Build"]'
m jobs-reordered ok \
  'j = d["jobs"]; d["jobs"] = {k: j[k] for k in
   ("cleanup", "plan", "personas", "cut", "acceptance", "acceptance-release")}'
m cleanup-job-gone        "AC1 jobs"              'd["jobs"].pop("cleanup")'
m extra-job "AC1 jobs" \
  'd["jobs"]["build"] = {"runs-on": "ubuntu-24.04", "permissions": {}, "steps": []}'
m plan-guard-wrong-ref    "AC1 plan guard"        'suball(PL, "refs/heads/develop", "refs/heads/main")'
m plan-guard-gone         "AC1 plan guard"        'PL["steps"][0]["run"] = "true"'
m plan-if-no-conclusion "AC1 plan if" \
  'PL["if"] = PL["if"].replace("workflow_run.conclusion", "workflow_run.status")'
m plan-if-no-head-branch "AC1 plan if" \
  'PL["if"] = PL["if"].replace("workflow_run.head_branch", "workflow_run.head_sha")'
# AC2
m plan-outputs-short      "AC2 outputs"           'o = PL["outputs"]; [o.pop(k) for k in list(o)[3:]]'
m plan-outputs-no-fips    "AC2 outputs"           'o = PL["outputs"]; [o.pop(k) for k in [k for k in o if "fips" in k]]'
m plan-output-miswired    "AC2 outputs"           'PL["outputs"]["digest"] = PL["outputs"]["digest_fips"]'
m plan-fips-not-inspected "AC2 inspect"           'suball(PL, "docker://${candidate_fips}", "docker://${candidate}")'
m plan-ref-indirection "AC2 inspect" \
  'stp(PL, "name the candidate")["run"] += "\nref=candidate\necho \"${!ref}\"\n"'
m plan-tag-lookup-with-v  "AC2 plan"              'suball(PL, "${version}-g*", "v${version}-g*")'
m plan-takes-first-tag    "AC2 two tags" \
  'suball(PL, "!= 1", "= 0"); suball(PL, "tag=$tags", "tag=$(head -n1 <<<\"$tags\")")'
m plan-failures-ignored   "AC2 missing"           'suball(PL, "exit 1", "true")'
m plan-digest-here-string "AC2 digest" \
  'stp(PL, "name the candidate")["run"] += "\nraw=$(skopeo inspect --raw docker://${candidate})\n" \
   "echo \"digest=sha256:$(sha256sum <<<\"$raw\" | cut -d\" \" -f1)\" >> \"$GITHUB_OUTPUT\"\n"'
m plan-other-hash         "AC2 digest"            'suball(PL, "sha256sum", "md5sum")'
# AC3
m acc-no-k8s              "AC3 matrix"            'dropval(A["strategy"]["matrix"], "k8s")'
m acc-no-arm              "AC3 matrix"            'dropval(A["strategy"]["matrix"], "ubuntu-24.04-arm")'
m acc-extra-suite         "AC3 matrix"            'A["strategy"]["matrix"]["extra"] = ["unit"]'
m acc-runs-on-fixed       "AC3 runs-on"           'A["runs-on"] = "ubuntu-24.04"'
m acc-no-plan-need        "AC3 needs"             'A["needs"] = []'
m acc-runs-on-dispatch-no "AC3 if"                'A.pop("if")'
m acc-checkout-no-ref "AC3 checkout ref" 'stp(A, "actions/checkout@")["with"].pop("ref")'
m acc-checkout-other-ref "AC3 checkout ref" 'stp(A, "actions/checkout@")["with"]["ref"] = "develop"'
m acc-checkout-keeps-credentials "AC3 checkout ref" \
  'stp(A, "actions/checkout@")["with"]["persist-credentials"] = "true"'
m acc-contents-write      "AC3 permissions"       'A["permissions"]["contents"] = "write"'
m acc-no-contents         "AC3 permissions"       'A["permissions"].pop("contents")'
m acc-extra-permission    "AC3 permissions"       'A["permissions"]["pull-requests"] = "read"'
m acc-copy-one-arch       "AC3 copy"              'suball(A, "--all", "")'
m acc-copy-no-production  "AC3 copy"              'suball(A, "oci:images/production", "oci:images/other")'
m acc-copy-no-fips        "AC3 copy"              'suball(A, "oci:images/fips", "oci:images/other")'
m acc-production-no-digest "AC3 copy" \
  'stp(A, "take both")["env"]["DIGEST_X"] = stp(A, "take both")["env"].pop("DIGEST")'
m acc-fips-no-digest "AC3 copy" \
  'stp(A, "take both")["env"]["DIGEST_X"] = stp(A, "take both")["env"].pop("DIGEST_FIPS")'
m acc-digests-swapped "AC3 digests file" \
  'suball(A, "\"$DIGEST\" \"$DIGEST_FIPS\"", "\"$DIGEST_FIPS\" \"$DIGEST\"")'
m acc-no-production-name  "AC3 digests file"      'suball(A, "image-production", "image")'
m acc-no-fips-name        "AC3 digests file"      'suball(A, "image-fips", "image-x")'
m acc-env-miswired "AC3 env" \
  'stp(A, "take both")["env"]["DIGEST"] = "${{ needs.plan.outputs.digest_fips }}"'
m acc-no-check-script     "AC3 check-acceptance"  'suball(A, "bin/check-acceptance.sh", "true")'
m acc-other-test          "AC3 other test"        'A["steps"].append({"name": "unit", "run": "go test ./..."})'
# AC4
m cut-not-after-acceptance "AC4 needs"            'CU["needs"] = ["plan"]'
m cut-runs-on-workflow-run "AC4 if"               'CU.pop("if", None)'
m cut-contents-write      "AC4 permissions"       'CU["permissions"]["contents"] = "write"'
m cut-pr-write-perm       "AC4 permissions"       'CU["permissions"]["pull-requests"] = "write"'
m cut-no-environment      "AC4 environment"       'CU.pop("environment", None)'
m cut-other-environment   "AC4 environment"       'CU["environment"] = "release"'
m cut-no-app-token "AC4 app token" \
  'CU["steps"] = [s for s in CU["steps"] if "create-github-app-token" not in str(s)]'
m cut-app-wrong-id "AC4 app token secrets" \
  'stp(CU, "create-github-app-token")["with"]["app-id"] = "${{ vars.APP_ID }}"'
m cut-app-wrong-key "AC4 app token secrets" \
  'stp(CU, "create-github-app-token")["with"]["private-key"] = "${{ secrets.OTHER_KEY }}"'
m cut-app-extra-scope "AC4 app token scope" \
  'stp(CU, "create-github-app-token")["with"]["permission-workflows"] = "write"'
m cut-app-no-pr-scope "AC4 app token scope" \
  'stp(CU, "create-github-app-token")["with"].pop("permission-pull-requests")'
m cut-app-contents-read "AC4 app token scope" \
  'stp(CU, "create-github-app-token")["with"]["permission-contents"] = "read"'
m cut-github-token "AC4 token" \
  '[s["env"].__setitem__("GH_TOKEN", "${{ github.token }}") for s in CU["steps"] if "GH_TOKEN" in (s.get("env") or {})]'
m cut-token-unused        "AC4 token"             'stp(CU, "create-github-app-token")["id"] = "unused"'
m cut-auto-merge "AC4 merge" \
  'CU["steps"].append({"name": "m", "run": "gh pr merge --auto --merge"})'
m cut-already-bumped-pr   "AC4 pr (a)"            'suball(CU, "[ \"$current\" = \"$next\" ]", "false")'
m cut-bump-wrong          "AC4 pr (b)"            'suball(CU, "${major}.$((minor + 1)).0", "${major}.${minor}.1")'
m cut-pr-into-main        "AC4 pr (b)"            'suball(CU, "--base develop", "--base main")'
m cut-pr-not-feature      "AC4 pr (b)"            'suball(CU, "feature/version-", "bump/version-")'
m cut-body-too-long       "AC4 pr body"           'suball(CU, "} > body.md", "seq 1 20; } > body.md")'
m cut-no-branch-lookup "AC4 pr (c)" \
  'suball(CU, "gh api \"repos/${REPO}/git/ref/heads/${branch}\"", "false")'
m cut-no-pr-lookup        "AC4 pr (c)"            'suball(CU, "[ \"$open\" = 0 ]", "[ \"$open\" != 99 ]")'
m cut-no-commit-lookup    "AC4 pr (c)"            'suball(CU, "[ \"$have\" != \"$next\" ]", "true")'
# AC6
m personas-gate-removed "AC6 gate" \
  'PE["if"] = PE["if"].replace("vars.PERSONA_UAT_ENABLED == " + Q + "true" + Q, "true")'
m personas-gate-loosened  "AC6 gate"              'PE["if"] = PE["if"].replace("== " + Q + "true" + Q, "!= " + Q + Q)'
m personas-other-env      "AC6 environment"       'PE["environment"] = "release"'
m personas-latest-runner  "AC6 runner"            'PE["runs-on"] = "ubuntu-latest"'
m personas-no-cut         "AC6 needs"             'PE["needs"] = [x for x in PE["needs"] if x != "cut"]'
m personas-no-id-token    "AC6 id-token"          'PE["permissions"].pop("id-token")'
m personas-other-registry "AC6 registry service"  'PE["services"]["registry"]["image"] = "registry:3"'
m personas-public-port    "AC6 loopback"          'PE["services"]["registry"]["ports"] = ["5000:5000"]'
m personas-checkout-own   "AC6 checkout ref"      'stp(PE, "actions/checkout@")["with"]["ref"] = "develop"'
m personas-copy-one-arch  "AC6 copy"              'suball(PE, "--all", "")'
m personas-copy-no-digest "AC6 copy" \
  'stp(PE, "put the candidate")["env"]["DIGEST_X"] = stp(PE, "put the candidate")["env"].pop("DIGEST")'
m personas-rehash "AC6 copy" \
  'stp(PE, "put the candidate")["run"] += "\nskopeo inspect --raw docker://localhost:5000/cache:rc | sha256sum\n"'
m personas-env-miswired "AC6 env" \
  'stp(PE, "put the candidate")["env"]["CANDIDATE"] = "${{ needs.plan.outputs.candidate_fips }}"'
m personas-crane          "AC6 crane"             'PE["steps"].append({"name": "c", "run": "crane pull x y"})'
m personas-release-mode "AC6 persona run" \
  'stp(PE, "--mode rc")["run"] = stp(PE, "--mode rc")["run"].replace("--mode rc", "--mode release")'
m personas-env-dropped    "AC6 persona run"       'stp(PE, "--mode rc")["env"].pop("PERSONA_UAT_TOKEN_BUDGET")'
m personas-no-identity    "AC6 identity token"    'suball(PE, "mint-identity", "x")'
m personas-uploads-all "AC6 uploads" \
  'PE["steps"].append({"uses": "actions/upload-artifact@" + "0" * 40, "with": {"path": "persona-uat-out"}})'
# AC7
m workflow-writes         "AC7 workflow permissions" 'd["permissions"]["contents"] = "write"'
m workflow-id-token       "AC7 workflow permissions" 'd["permissions"]["id-token"] = "write"'
m job-no-permissions      "AC7 job permissions"   'CU.pop("permissions")'
m second-id-token-job     "AC7 id-token"          'A["permissions"]["id-token"] = "write"'
m download-tool "AC7 install" \
  'CU["steps"].append({"name": "d", "run": "curl -fsSL https://x.example/t | sh"})'
m download-wget "AC7 install" \
  'CU["steps"].append({"name": "d", "run": "wget -O x https://x.example/t"})'
m setup-action            "AC7 install"           'A["steps"].insert(0, {"uses": "actions/setup-go@" + "0" * 40})'
m acc-pip-install         "AC7 install"           'A["steps"].append({"name": "i", "run": "pip install foo"})'
m pip-no-require-hashes "AC7 install" \
  'PE["steps"].append({"name": "i", "run": "python3 -m pip install --quiet --only-binary=:all: " \
   "-r bin/persona-uat-requirements.txt"})'
m pip-other-requirements "AC7 install" \
  'PE["steps"].append({"name": "i", "run": "python3 -m pip install --require-hashes --only-binary=:all: -r other.txt"})'
m go-build                "AC7 build"             'CU["steps"].append({"name": "b", "run": "go build ./..."})'
m docker-build            "AC7 build"             'A["steps"].append({"name": "b", "run": "docker build -t x ."})'
m apko-build              "AC7 build"             'CU["steps"].append({"name": "b", "run": "apko build a b c"})'
m melange-build           "AC7 build"             'CU["steps"].append({"name": "b", "run": "melange build x"})'
m build-sh                "AC7 build"             'CU["steps"].append({"name": "b", "run": "bin/build.sh"})'
m performance-test        "AC7 performance"       'A["steps"].append({"name": "performance test", "run": "true"})'
m no-concurrency          "AC7 concurrency"       'd.pop("concurrency")'
m cancel-running          "AC7 concurrency"       'd["concurrency"]["cancel-in-progress"] = "true"'
m group-per-run           "AC7 concurrency"       'd["concurrency"]["group"] = "promote-${{ github.run_id }}"'
m group-constant          "AC7 concurrency"       'd["concurrency"]["group"] = "promote"'
m job-level-group         "AC7 concurrency"       'CU["concurrency"] = {"group": "x"}'
# AC8
m ar-no-k8s               "AC8 matrix"            'dropval(AR["strategy"]["matrix"], "k8s")'
m ar-no-arm               "AC8 matrix"            'dropval(AR["strategy"]["matrix"], "ubuntu-24.04-arm")'
m ar-runs-on-fixed        "AC8 runs-on"           'AR["runs-on"] = "ubuntu-24.04"'
m ar-no-personas-need     "AC8 needs"             'AR["needs"] = ["plan"]'
m ar-runs-after-dispatch  "AC8 if"                'AR["if"] = "needs.personas.result == " + Q + "success" + Q'
m ar-ignores-personas     "AC8 if"                'AR["if"] = "github.event_name == " + Q + "workflow_run" + Q'
m ar-contents-write       "AC8 permissions"       'AR["permissions"]["contents"] = "write"'
m ar-checkout-no-ref "AC8 checkout ref" 'stp(AR, "actions/checkout@")["with"].pop("ref")'
m ar-checkout-other-ref "AC8 checkout ref" 'stp(AR, "actions/checkout@")["with"]["ref"] = "develop"'
m ar-no-contents          "AC8 permissions"       'AR["permissions"].pop("contents")'
m ar-extra-permission     "AC8 permissions"       'AR["permissions"]["pull-requests"] = "read"'
m ar-copy-one-arch        "AC8 copy"              'suball(AR, "--all", "")'
m ar-digests-swapped "AC8 digests file" \
  'suball(AR, "\"$DIGEST\" \"$DIGEST_FIPS\"", "\"$DIGEST_FIPS\" \"$DIGEST\"")'
m ar-env-miswired "AC8 env" \
  'stp(AR, "take both")["env"]["DIGEST_FIPS"] = "${{ needs.plan.outputs.digest }}"'
# AC9
m cl-runs-after-failure   "AC9 if"                'CL["if"] = "!cancelled()"'
m cl-runs-after-skip "AC9 if" \
  'CL["if"] = CL["if"].replace("needs.personas.result == " + Q + "success" + Q,
   "needs.personas.result != " + Q + "failure" + Q)'
m cl-not-after-ar         "AC9 needs"             'CL["needs"] = ["personas"]'
m cl-needs-plan           "AC9 needs"             'CL["needs"] = ["acceptance-release", "personas", "plan"]'
m cl-extra-permission     "AC9 permissions"       'CL["permissions"]["pull-requests"] = "write"'
m cl-packages-read        "AC9 permissions"       'CL["permissions"]["packages"] = "read"'
m cl-no-contents-write    "AC9 permissions"       'CL["permissions"].pop("contents")'
m cl-no-actions-read      "AC9 permissions"       'CL["permissions"].pop("actions")'
m cl-actions-write        "AC9 permissions"       'CL["permissions"]["actions"] = "write"'
m run-name-gone           "AC9 run-name"          'd.pop("run-name")'
m run-name-github-sha "AC9 run-name" \
  'd["run-name"] = "Promote ${{ github.sha }}"'
m run-name-no-prefix "AC9 run-name" \
  'd["run-name"] = d["run-name"].replace("Promote ", "")'
m cl-reference-step ok \
  'refstep()'
m cl-checkout-added "AC9 checkout" \
  'refstep(); CL["steps"].insert(0, {"uses": "actions/checkout@" + "0" * 40})'
m cl-env-from-plan "AC9 env" \
  'refstep(); CL["steps"][0]["env"]["COMMIT"] = "${{ needs.plan.outputs.commit }}"'
m cl-env-extra-key        "AC9 env"               'refstep(); CL["steps"][0]["env"]["X"] = "1"'
m cl-env-no-repo          "AC9 env"               'refstep(); CL["steps"][0]["env"].pop("REPO")'
m cl-runs-git             "AC9 git"               'refstep(add="\ngit tag -l\n")'
m cl-pushes-tags          "AC9 push"              'refstep(add="\ngit push origin :refs/tags/x\n")'
m cl-other-api-call       "AC9 calls"             'refstep(add="\ngh api \"repos/${REPO}/branches\" --jq length\n")'
m cl-deletes-kept-tags "AC9 tags" \
  'refstep(("is_kept \"${t##*-g}\" || gh", "gh"))'
m cl-deletes-non-ci-tags "AC9 tags" \
  'refstep(("[0-9]*.[0-9]*.[0-9]*-g????????????) is_kept \"${t##*-g}\" ||", "*) is_kept \"${t##*-g}\" ||"))'
m cl-develop-not-kept "AC9 tags" \
  'refstep(("{ echo \"$dev\"", "{ true"))'
m cl-deletes-every-version "AC9 versions" \
  'refstep(("if [ $del = 1 ]", "if true"))'
m cl-deletes-untagged "AC9 versions" \
  'refstep(("[ -n \"$tags\" ] || continue",
            "if [ -z \"$tags\" ]; then gh api -X DELETE \"$package/$id\"; continue; fi"))'
m cl-deletes-mixed-versions "AC9 versions" \
  'refstep(("del=1\n", "del=0\n"), ("&& del=0", "|| del=1"))'
m cl-kept-only-with-git-tag "AC9 versions" \
  'refstep(("is_kept() {", "kept=$(for k in $kept; do gh api --paginate \"repos/${REPO}/git/matching-refs/tags\" " \
   "--jq \".[].ref\" | grep \"g$k\" || true; done | sed \"s/.*-g//\")\nis_kept() {"))'
m cl-ignores-tag-failure "AC9 failed delete (tag)" \
  'refstep(("\"repos/${REPO}/git/refs/tags/${t}\"", "\"repos/${REPO}/git/refs/tags/${t}\" || true"))'
m cl-ignores-version-failure "AC9 failed delete (version)" \
  'refstep(("gh api -X DELETE \"$package/$id\"\ndone", "gh api -X DELETE \"$package/$id\" || true\ndone"))'
m cl-ignores-running-promote "AC9 tags" \
  'refstep(("select(.status != \"completed\")", "select(.status == \"none\")"))'
m cl-deletes-shared-platform "AC9 versions" \
  'refstep(("grep -qxF \"$c\" <<<\"$safe\" && continue", "true"))'
m cl-leaves-orphan-platform "AC9 versions" \
  'refstep(("gh api -X DELETE \"$package/$cid\"", "true"))'
m cl-platform-after-index "AC9 order" \
  'refstep(("  for c in $kids; do",
            "  gh api -X DELETE \"$package/$id\"\n  for c in $kids; do"),
           ("\n  gh api -X DELETE \"$package/$id\"\ndone <<<", "\ndone <<<"))'
m cl-reads-head-sha "AC9 tags" \
  'refstep(("| .display_title | ltrimstr(\"Promote \")", "| .head_sha"))'
m cl-lookup-in-for-list "AC9 failed lookup" \
  'refstep(("  kids=$(children \"$name\")\n  for c in $kids; do", "  for c in $(children \"$name\"); do"))'

wait
for i in $(seq 1 "$ncase"); do
  cat "$work/res.$i"
  case $(head -c4 "$work/res.$i") in PASS) pass=$((pass+1));; *) failn=$((failn+1));; esac
done
echo "promote-wiring: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
