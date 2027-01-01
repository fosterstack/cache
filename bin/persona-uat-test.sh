#!/usr/bin/env bash
# proves: REQ-UAT-001-AC1, REQ-UAT-001-AC2, REQ-UAT-001-AC3, REQ-UAT-001-AC4, REQ-UAT-001-AC5
# The persona UAT driver against a stub agent, a fake `docker` (it really serves the endpoint's counter on the
# published port), fake kind/kubectl/skopeo and a fake identity-token endpoint on 127.0.0.1. Each run is one driver
# call; the checks then read what the stub saw (request, argv, environment, token file, start and end times), the
# stderr lines, the fake docker's log and the decrypted reports.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
driver="$root/bin/persona-uat.py"
work=$(mktemp -d -t cache4-uattest.XXXXXX)
cleanup() {
  for f in "$work"/*/state/pids/* "$work"/oidc.pid; do
    [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true
  done
  [ -d "$work" ] && rm -rf -- "$work"
}
trap cleanup EXIT
mkdir -p "$work/hostbin" "$work/sdk"

# --- fixtures: a repo with public docs, a tools file, a test key pair, fake host tools ---
repo="$work/repo"; mkdir -p "$repo/docs"
printf "# README\nhttps://docs.example.test/guide\n" >"$repo/README.md"
echo "install" >"$repo/docs/install.md"; echo "gradle" >"$repo/docs/gradle.md"
echo "UNRELEASED" >"$repo/docs/next-release-notes.md"
hex() { printf "$1%.0s" $(seq 64); }
IMG="ghcr.io/example/cache@sha256:$(hex a)"
cat >"$work/tools.json" <<JSON
{"capture": "n/n@sha256:$(hex b)", "cosign": "n/c@sha256:$(hex 5)", "gitlab-runner": "n/g@sha256:$(hex 2)",
 "gradle": "n/gr@sha256:$(hex 7)", "jenkins": "n/j@sha256:$(hex 1)", "kind": "n/k@sha256:$(hex 3)",
 "kubectl": "n/kc@sha256:$(hex 6)", "maven": "n/m@sha256:$(hex 8)", "shell": "n/s@sha256:$(hex 4)"}
JSON
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/test.key" -out "$work/test.pem" -subj "/CN=uat-test" \
  -days 2 >/dev/null 2>&1

cat >"$work/hostbin/kind" <<'SH'
#!/usr/bin/env bash
if [ "$1 $2" = "create cluster" ]; then
  while [ $# -gt 0 ]; do [ "$1" = --kubeconfig ] && kc=$2; shift; done
  echo '{}' >"$kc"
fi
exit 0
SH
cat >"$work/hostbin/skopeo" <<'SH'
#!/usr/bin/env bash
for a in "$@"; do case "$a" in docker-archive:*) f=${a#docker-archive:}; : >"${f%%:*}";; esac; done
exit 0
SH
cat >"$work/hostbin/kubectl" <<'SH'
#!/usr/bin/env python3
import base64, json, sys, time
a = sys.argv[1:]
if "--kubeconfig" in a and {"config", "view", "--raw", "json"} <= set(a):
    ca = base64.b64encode(b"uat-marker-ca").decode()
    print(json.dumps({"apiVersion": "v1", "kind": "Config", "current-context": "k",
          "clusters": [{"name": "k",
                        "cluster": {"server": "https://127.0.0.1:6443", "certificate-authority-data": ca}}],
          "users": [{"name": "k", "user": {"client-certificate-data": "Q0M=", "client-key-data": "Q0s="}}],
          "contexts": [{"name": "k", "context": {"cluster": "k", "user": "k"}}]}))
elif "token" in a:
    d = int(a[a.index("--duration") + 1].rstrip("s"))
    b = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    print(b({"alg": "none"}) + "." + b({"iat": int(time.time()), "exp": int(time.time()) + d}) + ".x")
SH
chmod +x "$work/hostbin/"*

# the endpoint: /metrics exposes the counter, every other request counts
cat >"$work/endpoint.py" <<'PY'
import http.server, os, sys
n = [0]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path.startswith("/metrics"):
            body = ("# TYPE fscache_http_requests_total counter\n"
                    "fscache_http_requests_total{method=\"GET\",status=\"200\"} %d\n" % n[0]).encode()
        else:
            n[0] += 1; body = b"ok"
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
open(sys.argv[1] + ".tmp", "w").write(str(srv.server_address[1]))
os.replace(sys.argv[1] + ".tmp", sys.argv[1])
srv.serve_forever()
PY

# the fake docker: logs every call; `run -d -p 127.0.0.1::C` starts a server on a free port that `port CID C/tcp`
# then names; `logs` of a capture container answers as tshark does, in the shape the plan's "_capture" picks
cat >"$work/docker.tmpl" <<'PY'
#!/usr/bin/env python3
import json, os, re, subprocess, sys, time, uuid
S = "__STATE__"
a = sys.argv[1:]
for sub in ("pids", "names", "ports", "cap", "personas"):
    os.makedirs(S + "/" + sub, exist_ok=True)
with open(S + "/log", "a") as fh:
    fh.write(json.dumps(a) + "\n")
def read(path):
    try: return open(S + path).read()
    except OSError: return ""
def capture(mode):
    rows = ["127.0.0.11\t\texample.net", "127.0.0.11\t\tcdn.observed.test", "127.0.0.11\t\tdocs.example.test",
            "127.0.0.11\t\t7.113.0.203.in-addr.arpa", "127.0.0.11\t\t7.0.8.b.d.0.ip6.arpa",
            "203.0.113.7\t\t", "\t2001:db8::7\t", "172.18.0.5\t\t"]
    rows += {"shortrow": ["203.0.113.9\tx.test"], "tworow": ["203.0.113.9\t2001:db8::9\t"],
             "noaddr": ["\t\tx.test"]}.get(mode, [])
    err = ["Capturing on 'any'"]
    if mode != "nocount": err.append("7 packets captured")
    if mode == "dropped": err.append("2 packets dropped from any")
    if mode != "quiet": print("\n".join(rows), flush=True)
    print("\n".join(err), file=sys.stderr)
cid = "c" + uuid.uuid4().hex[:11]
if a[:2] == ["run", "-d"]:
    j = " ".join(a)
    if "--entrypoint /usr/bin/tshark" in j:
        net = a[a.index("--network") + 1]
        held = net.startswith("container:") and net.endswith("-holder")
        open(S + "/cap/" + cid, "w").write(net[len("container:"):-len("-holder")] if held else "")
    pub = a[a.index("-p") + 1] if "-p" in a else ""
    cport = pub[len("127.0.0.1::"):] if pub.startswith("127.0.0.1::") else ""
    if cport.isdigit():
        pf = S + "/ports/" + cid
        p = subprocess.Popen([sys.executable, "__ENDPOINT__", pf], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        open(S + "/pids/" + cid, "w").write(str(p.pid))
        for _ in range(200):
            if os.path.exists(pf): break
            time.sleep(0.05)
        image = next(x for x in a if "@sha256:" in x)
        with open(S + "/published", "a") as fh:
            fh.write(json.dumps([cid, image, cport]) + "\n")
        net = re.search(r"--network (\S+) --network-alias endpoint", j)
        if net:
            open(S + "/names/" + net.group(1), "w").write(read("/ports/" + cid))
    print(cid)
elif a[:1] == ["port"]:
    port = read("/ports/" + a[1])
    if not port: sys.exit(1)
    print("127.0.0.1:" + port)
elif a[:1] == ["inspect"]:
    print("172.18.0.5 " if "NetworkSettings" in " ".join(a) else "true")
elif a[:1] == ["rm"]:
    for c in a[2:]:
        try: os.kill(int(open(S + "/pids/" + c).read()), 9)
        except Exception: pass
elif a[:1] == ["logs"] and os.path.exists(S + "/cap/" + a[-1]):
    modes = json.load(open(S + "/../plan.json")).get("_capture", {})
    persona = read("/personas/" + read("/cap/" + a[-1]))
    capture(modes.get(persona, modes.get("*", "quiet")))
PY
sed -i "s#__ENDPOINT__#$work/endpoint.py#" "$work/docker.tmpl"

# the stub agent: records its request, argv, environment, token file, kubeconfig and run window; writes its
# transcript and journal; makes one counted request; sleeps plan[persona].sleep seconds (sampling its token file);
# answers a break when plan[persona].block and one key too many when plan[persona].extra
cat >"$work/stub.py" <<'PY'
import hashlib, json, os, stat, sys, time, urllib.request
case, rest = sys.argv[1], sys.argv[2:]
req = json.loads(sys.stdin.read())
plan = json.load(open(case + "/plan.json"))
who = req["persona"]
p = plan.get(who, plan.get("*", {}))
tf = os.environ.get("ANTHROPIC_IDENTITY_TOKEN_FILE")
docs = {}
for d, _, fs in os.walk(req["docs_dir"]):
    for f in fs:
        path = os.path.join(d, f)
        docs[os.path.relpath(path, req["docs_dir"])] = hashlib.sha256(open(path, "rb").read()).hexdigest()
kc = req["docs_dir"] + "/kubeconfig"
rec = {"req": req, "argv": rest, "start": time.time(), "end": None, "last": time.time(), "docs": docs,
       "env": sorted(os.environ), "token_file": tf, "token_values": [],
       "kubeconfig": open(kc).read() if os.path.isfile(kc) else None,
       "token_mode": oct(stat.S_IMODE(os.stat(tf).st_mode)) if tf and os.path.exists(tf) else None}
os.makedirs(case + "/rec", exist_ok=True)
def save():
    json.dump(rec, open(case + "/rec/tmp-" + who, "w"))
    os.replace(case + "/rec/tmp-" + who, case + "/rec/" + who + ".json")
def arg(flag):
    return rest[rest.index(flag) + 1]
net = arg("--network").split(":", 1)[1].rsplit("-holder", 1)[0]
open(case + "/state/personas/" + net, "w").write(who)
text = "TRANSCRIPT-MARK %s\n" % who
if p.get("big"):
    text += "".join("line %06d of the whole transcript\n" % i for i in range(60000))
if p.get("secrets"):
    text += "model " + req["model"] + " here\njwt eyJhbGciOiJSUzI1.c2lnbmF0dXJl end\n"
    text += "key sk-ant_0123-abcdefgh end\ndigest sha256:" + "0123456789abcdef" * 4 + " end\n"
open(arg("--transcript-file"), "w").write(text)
open(arg("--journal-file"), "w").write("JOURNAL-MARK %s\n" % who)
print("STDERR-MARK " + who, file=sys.stderr, flush=True)
port = open(case + "/state/names/" + net).read().strip()
urllib.request.urlopen("http://127.0.0.1:%s/probe" % port, timeout=5).read()
end = time.time() + p.get("sleep", 0)
while True:
    if tf:
        try:
            v = open(tf).read()
            if v not in rec["token_values"]: rec["token_values"].append(v)
        except OSError: pass
    rec["last"] = time.time(); save()
    if time.time() >= end: break
    time.sleep(0.2)
rec["end"] = time.time(); save()
f = {"kind": "break", "case": 1, "text": "stub break"} if p.get("block") else \
    {"kind": "tried", "case": 1, "text": "stub tried"}
answer = {"findings": [f], "tokens": p.get("tokens", 5)}
if p.get("extra"): answer[p["extra"]] = []
print(json.dumps(answer))
PY

# the identity-token endpoint: a distinct value per request; mode file "500" makes it fail
cat >"$work/oidc.py" <<'PY'
import http.server, json, sys, threading
port_file, hits_file, mode_file = sys.argv[1:4]
n, lock = [0], threading.Lock()
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        with lock:
            n[0] += 1
            hit = {"auth": self.headers.get("Authorization"), "path": self.path}
            open(hits_file, "a").write(json.dumps(hit) + "\n")
            mine = n[0]
        if open(mode_file).read().strip() == "500":
            self.send_response(500); self.send_header("Content-Length", "0"); self.end_headers()
            return
        body = json.dumps({"value": "tok-%d" % mine}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
open(port_file, "w").write(str(srv.server_address[1]))
srv.serve_forever()
PY
echo ok >"$work/oidc.mode"; : >"$work/oidc.hits"
python3 "$work/oidc.py" "$work/oidc.port" "$work/oidc.hits" "$work/oidc.mode" &
echo $! >"$work/oidc.pid"
for _ in $(seq 50); do [ -s "$work/oidc.port" ] && break; sleep 0.1; done
oidc_url="http://127.0.0.1:$(cat "$work/oidc.port")/token?api-version=2.0"

# run NAME PLAN_JSON [ENV=VALUE...] -- [driver args]: one driver run in $work/NAME (rc, stderr, wall seconds kept)
run() {
  local n=$1 plan=$2; shift 2; local envx=()
  while [ "${1:-}" != "--" ]; do envx+=("$1"); shift; done; shift
  local d="$work/$n"; mkdir -p "$d/state" "$d/out"; echo "$plan" >"$d/plan.json"
  sed "s#__STATE__#$d/state#" "$work/docker.tmpl" >"$d/docker"; chmod +x "$d/docker"
  local t0 t1 rc=0; t0=$(date +%s.%N)
  env -i PATH="$work/hostbin:$PATH" HOME="$HOME" LANG=C PERSONA_UAT_MODEL=test-model-xyz "${envx[@]}" \
    timeout 110 python3 "$driver" --image "$IMG" --repo "$repo" --out "$d/out" --tools "$work/tools.json" \
    --previous v1.4.10 --recipient "$work/test.pem" --agent "python3 $work/stub.py $d" --docker "$d/docker" \
    --ready-timeout 20 --agent-timeout 60 --min-persona-seconds 1 --settle-quiet 0.3 --settle-max 5 \
    --android-sdk "$work/sdk" "$@" >"$d/stdout" 2>"$d/stderr" || rc=$?
  t1=$(date +%s.%N); echo "$rc" >"$d/rc"; echo "$t0 $t1" >"$d/time"
}

# sanity: one agent blocks at once, the rest run; no token variables
run base '{"gradle-platform-engineer":{"block":true},"*":{"sleep":2}}' -- --job-budget 600
# every case of AC1, AC2, AC4, AC5: five agents side by side, each with its own identity token, renewed every second
run main '{"gradle-platform-engineer":{"sleep":3.5,"tokens":1000000000},"*":{"sleep":3.5}}' \
  ACTIONS_ID_TOKEN_REQUEST_URL="$oidc_url" ACTIONS_ID_TOKEN_REQUEST_TOKEN=REQ-TOKEN \
  GITHUB_STEP_SUMMARY="$work/main.summary" -- --identity-renew-seconds 1
# no token budget: a garbage value is no refusal
run garb '{"*":{}}' PERSONA_UAT_TOKEN_BUDGET=garbage -- 
# time limits: --agent-timeout 3, readme-evaluator --evaluator-seconds 1; a stub that is not cut ends after 60
run tmo '{"*":{"sleep":60}}' -- --agent-timeout 3 --evaluator-seconds 1
run bud '{"*":{"sleep":30}}' -- --job-budget 10 --evaluator-seconds 100
run min '{"*":{"sleep":1}}' -- --job-budget 2 --min-persona-seconds 5
# a failing first mint
cp "$work/oidc.hits" "$work/main/hits"; echo 500 >"$work/oidc.mode"; : >"$work/oidc.hits"
run oidc500 '{"*":{"sleep":1}}' ACTIONS_ID_TOKEN_REQUEST_URL="$oidc_url" ACTIONS_ID_TOKEN_REQUEST_TOKEN=REQ-TOKEN -- 
cp "$work/oidc.hits" "$work/oidc500/hits"; echo ok >"$work/oidc.mode"
# --android-sdk missing, and a file
run nosdk '{"*":{}}' -- --android-sdk "$work/does-not-exist"
echo x >"$work/sdkfile"
run filesdk '{"*":{}}' -- --android-sdk "$work/sdkfile"
# no --port option; a time limit under the minimum; one report that cannot be encrypted
run noport '{"*":{}}' -- --port 20000
run short '{"*":{"sleep":1}}' -- --agent-timeout 2 --min-persona-seconds 2.5
mkdir -p "$work/sslbin"
cat >"$work/sslbin/openssl" <<SH
#!/usr/bin/env bash
if [[ " \$* " == *" -encrypt "* && " \$* " == *"/maven-jenkins-ci.cms "* ]]; then
  while [ "\$1" != -out ]; do shift; done
  cat >/dev/null; echo partial >"\$2"; exit 1
fi
exec $(command -v openssl) "\$@"
SH
chmod +x "$work/sslbin/openssl"
run enc '{"maven-jenkins-ci":{"sleep":2},"android-developer":{"sleep":4},"*":{}}' \
  PATH="$work/sslbin:$work/hostbin:$PATH" --
# the network capture: one clean agent and one way of being incomplete for each other one
run net '{"*":{},"_capture":{"gradle-platform-engineer":"clean","maven-jenkins-ci":"nocount",
  "readme-evaluator":"dropped","on-call-engineer":"shortrow","android-developer":"tworow"}}' --
run noaddr '{"*":{},"_capture":{"*":"noaddr"}}' --
# the transcript file: passing, failing and cut off; the scrubbing; answers with a key too many
run tr '{"gradle-platform-engineer":{"block":true,"big":true,"secrets":true},"maven-jenkins-ci":{"sleep":8},"*":{}}' \
  -- --agent-timeout 3
run keys '{"gradle-platform-engineer":{"extra":"transcript"},"maven-jenkins-ci":{"extra":"commands"},
  "readme-evaluator":{"extra":"actions"},"on-call-engineer":{"extra":"note"},"*":{}}' --

cat >"$work/cases.py" <<'PY'
import glob, importlib.util, json, os, re, stat, subprocess, sys, tempfile, time
sys.dont_write_bytecode = True
W, ROOT = sys.argv[1:3]
NAMES = ["gradle-platform-engineer", "maven-jenkins-ci", "readme-evaluator", "on-call-engineer", "android-developer"]
fails = 0
def case(name):
    def deco(fn):
        global fails
        try:
            fn(); print("ok: " + name)
        except Exception as e:
            fails += 1; print("FAIL: " + name + " -- " + (str(e) or type(e).__name__)[:300])
    return deco
def load_driver():
    spec = importlib.util.spec_from_file_location("persona_uat", ROOT + "/bin/persona-uat.py")
    driver = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(driver)
    return driver
class Recs(dict):
    def __missing__(s, k): raise AssertionError("agent %s was never started" % k)
class R:
    def __init__(s, n):
        s.d = W + "/" + n
        s.rc = int(open(s.d + "/rc").read()); s.err = open(s.d + "/stderr").read().splitlines()
        t0, t1 = map(float, open(s.d + "/time").read().split()); s.wall, s.t0 = t1 - t0, t0
        s.rec = Recs((os.path.basename(f)[:-5], json.load(open(f))) for f in glob.glob(s.d + "/rec/*.json"))
        try: s.dlog = [json.loads(l) for l in open(s.d + "/state/log")]
        except OSError: s.dlog = []
    def report(s, name):
        f = "%s/out/%s.cms" % (s.d, name)
        assert os.path.isfile(f) and os.path.getsize(f) > 0, "no %s.cms" % name
        r = subprocess.run(["openssl", "cms", "-decrypt", "-inform", "DER", "-in", f, "-recip", W + "/test.pem",
                            "-inkey", W + "/test.key"], capture_output=True)
        assert r.returncode == 0, "cannot decrypt %s.cms" % name
        return r.stdout.decode()
    def verdict(s, name):
        m = [l for l in s.err if re.fullmatch(r"persona-uat: %s: (pass|fail)" % name, l)]
        assert len(m) == 1, "%d pass/fail lines for %s" % (len(m), name)
        return m[0].rsplit(" ", 1)[1]
    def span(s, name):
        r = s.rec[name]
        return r["last"] - r["start"]
base, main, garb, tmo, bud, mn, o5, nosdk, filesdk = (R(n) for n in
    ("base", "main", "garb", "tmo", "bud", "min", "oidc500", "nosdk", "filesdk"))
noport, short, enc, net, noaddr, tr, keys = (R(n) for n in
    ("noport", "short", "enc", "net", "noaddr", "tr", "keys"))

@case("harness: a run writes a decryptable report for gradle, maven, readme and on-call, and their pass/fail lines")
def _():
    for n in NAMES[:4]:
        assert base.report(n).startswith("VERDICT:"), n
    assert base.verdict("gradle-platform-engineer") == "fail"
    assert [base.verdict(n) for n in NAMES[1:4]] == ["pass"] * 3
    assert base.rc == 1 and base.err[-1] == "persona-uat: overall: fail", (base.rc, base.err[-1])

@case("AC1: the five agents get a request; each asks for 3 happy paths, 20 edge uses, 20 break attempts, in order")
def _():
    assert sorted(main.rec) == sorted(NAMES), "agents that ran: %s" % sorted(main.rec)
    for n in NAMES:
        t = " ".join(main.rec[n]["req"]["instructions"].lower().split())
        pos = [t.find(k) for k in ("at least three happy path", "at least twenty different edge use",
                                   "at least twenty different break attempt")]
        assert all(x >= 0 for x in pos) and pos == sorted(pos), "%s: %s" % (n, pos)
        assert "one or more" not in t and not re.search(r"at least ten|ten different", t), n
@case("AC1: the request has exactly the keys persona, instructions, docs_dir, endpoint, image, model, tools")
def _():
    for n in NAMES:
        k = sorted(main.rec[n]["req"])
        want = sorted("persona instructions docs_dir endpoint image model tools".split())
        assert k == want, "%s: %s" % (n, k)

@case("AC2: all five run side by side: their windows overlap and the wall time is under 60% of their sum")
def _():
    rs = [main.rec[n] for n in NAMES]
    assert max(r["start"] for r in rs) < min(r["end"] for r in rs), "windows do not overlap"
    total = sum(r["end"] - r["start"] for r in rs)
    assert main.wall < 0.6 * total, "wall %.1fs, sum %.1fs" % (main.wall, total)
@case("AC2: five .cms files, one pass/fail line each, the overall line last and the exit 0 when none blocks")
def _():
    for n in NAMES:
        main.report(n); assert main.verdict(n) == "pass", n
    assert main.rc == 0 and main.err[-1] == "persona-uat: overall: pass"
    assert len([l for l in main.err if l.startswith("persona-uat: overall")]) == 1
@case("AC2: the summary lists the five agents in order")
def _():
    got = [l.split(": ")[1] for l in open(W + "/main.summary").read().splitlines() if l.split(": ")[1:2] != ["overall"]]
    assert got == NAMES, got
@case("AC2: each agent has its own network, endpoint container, sandbox, transcript, journal and label")
def _():
    for key in ("docs_dir",):
        assert len({main.rec[n]["req"][key] for n in NAMES}) == 5, key
    for flag in ("--transcript-file", "--journal-file", "--label", "--network"):
        assert len({main.rec[n]["argv"][main.rec[n]["argv"].index(flag) + 1] for n in NAMES}) == 5, flag
    nets = [c for c in main.dlog if c[:2] == ["network", "create"]]
    imgs = [c for c in main.dlog if c[:2] == ["run", "-d"] and "-p" in c and c[-1].startswith("ghcr.io/example/cache@")]
    assert len(nets) == 5 and len(imgs) == 5, (len(nets), len(imgs))
@case("AC2: a blocking agent fails the run (exit 1) after the other agents ended and were recorded")
def _():
    assert base.rc == 1 and base.verdict("gradle-platform-engineer") == "fail"
    assert set(base.rec) == set(NAMES), sorted(base.rec)
    for n in NAMES[1:]:
        assert base.rec[n]["end"] and base.verdict(n) == "pass" and base.report(n), n
    assert base.err[-1] == "persona-uat: overall: fail"
    lines = [i for i, l in enumerate(base.err) if re.fullmatch(r"persona-uat: [a-z-]+: (pass|fail)", l)]
    assert lines[-1] == len(base.err) - 1 and len(lines) == 6, "overall line is not after the five agents"

@case("AC3: no request carries token_budget")
def _():
    for n in NAMES: assert "token_budget" not in main.rec[n]["req"], n
@case("AC3: PERSONA_UAT_TOKEN_BUDGET=garbage is no refusal")
def _():
    assert garb.rc == 0, "exit %d: %s" % (garb.rc, garb.err[-1])
    assert sorted(garb.rec) == sorted(NAMES)
@case("AC3: a report of an agent that used a billion tokens has no token-cap line")
def _():
    assert "token cap" not in main.report("gradle-platform-engineer").lower(), "the report has a token-cap line"
    for n in NAMES: assert "token cap" not in garb.report(n).lower(), n
# the driver says at which limit it cut; a slow host may cut a stub before its first record
def cut(n, limit):
    r, said = tmo.rec.get(n), "persona-uat: %s: reason: timed out after %ss" % (n, limit)
    assert said in tmo.err and (r is None or r["end"] is None), (n, r and r["end"], [l for l in tmo.err if n in l])
    assert tmo.verdict(n) == "fail", n
@case("AC3: --agent-timeout cuts an agent that sleeps longer; it is blocking; the others still end")
def _():
    for n in ("gradle-platform-engineer", "maven-jenkins-ci", "on-call-engineer", "android-developer"):
        cut(n, 3)
    assert tmo.rc == 1 and tmo.err[-1] == "persona-uat: overall: fail", (tmo.rc, tmo.err[-1])
    # not cut early: load can only lengthen this time
    with tempfile.TemporaryDirectory() as d:
        t0 = time.monotonic()
        why = load_driver().run_agent(["sleep"], ["60"], {}, d, 2)[2]
        took = time.monotonic() - t0
    assert why == "timed out after 2s" and 2 <= took < 30, (why, took)
@case("AC3: readme-evaluator is cut at --evaluator-seconds when that is under --agent-timeout")
def _():
    cut("readme-evaluator", 1)
@case("AC3: an agent is never given more than what is left of --job-budget")
def _():
    for n in NAMES:
        left = 10 - (bud.rec[n]["start"] - bud.t0)      # what --job-budget 10 had left when this window opened
        assert bud.rec[n]["end"] is None and bud.span(n) <= left + 2, (n, bud.span(n), left)
@case("AC3: an agent that cannot get --min-persona-seconds is blocking and never started")
def _():
    assert not mn.rec, "started: %s" % sorted(mn.rec)
    assert mn.rc == 1 and [mn.verdict(n) for n in NAMES] == ["fail"] * 5

def toks(n): return main.rec[n]["token_values"]
@case("AC4: the driver asks the endpoint with audience https://api.anthropic.com and the bearer header")
def _():
    hits = [json.loads(l) for l in open(W + "/main/hits")]
    assert hits, "the identity endpoint was never asked"
    assert all(h["auth"] == "bearer REQ-TOKEN" and "audience=https://api.anthropic.com" in h["path"]
                        and h["path"].startswith("/token?api-version=2.0&") for h in hits), hits[:1]
@case("AC4: each agent has its own token file (ANTHROPIC_IDENTITY_TOKEN_FILE), mode 0600, outside every sandbox, "
      "gone after the run")
def _():
    files = [main.rec[n]["token_file"] for n in NAMES]
    assert all(files) and len(set(files)) == 5, files
    sandboxes = [os.path.realpath(main.rec[n]["req"]["docs_dir"]) for n in NAMES]
    for f in files:
        assert not any(os.path.realpath(f).startswith(s + os.sep) for s in sandboxes), f
        assert not os.path.exists(f), "still there: " + f
    for n in NAMES:
        assert main.rec[n]["token_mode"] == "0o600", (n, main.rec[n]["token_mode"])
        assert [e for e in main.rec[n]["env"] if e.startswith("ANTHROPIC_")] == ["ANTHROPIC_IDENTITY_TOKEN_FILE"], n
@case("AC4: no two agents ever hold the same token, and a token is renewed while an agent runs")
def _():
    allv = [set(toks(n)) for n in NAMES]
    assert all(allv) and sum(len(s) for s in allv) == len(set().union(*allv)), allv
    assert all(len(s) >= 2 for s in allv), [len(s) for s in allv]
@case("AC4: with the URL unset nothing is minted and no agent names a token file")
def _():
    for n in NAMES:
        assert base.rec[n]["token_file"] is None and "ANTHROPIC_IDENTITY_TOKEN_FILE" not in base.rec[n]["env"], n
@case("AC4: a failing first mint (500) starts no agent and every agent is blocking")
def _():
    assert not o5.rec, "started: %s" % sorted(o5.rec)
    assert len(open(o5.d + "/hits").read().splitlines()) >= 1, "the endpoint was never asked"
    assert o5.rc == 1 and [o5.verdict(n) for n in NAMES] == ["fail"] * 5

@case("AC5: android-developer is asked for a real Android project, Kotlin DSL and the Android Gradle Plugin")
def _():
    t = " ".join(main.rec["android-developer"]["req"]["instructions"].lower().split())
    for k in ("real android project", "kotlin dsl", "android gradle plugin", "endpoint:"):
        assert k in t, k
@case("AC5: android-developer gets the same public docs as gradle-platform-engineer")
def _():
    a, g = main.rec["android-developer"], main.rec["gradle-platform-engineer"]
    assert a["docs"] == g["docs"] and set(a["docs"]) == {"README.md", "docs/install.md", "docs/gradle.md"}, a["docs"]
    assert a["req"]["tools"] == g["req"]["tools"]
@case("AC5: only android-developer is handed --android-sdk, with the driver's own value")
def _():
    for n in NAMES:
        argv = main.rec[n]["argv"]
        if n == "android-developer":
            assert argv[argv.index("--android-sdk") + 1] == W + "/sdk", argv
        else:
            assert "--android-sdk" not in argv, n
@case("AC5: --android-sdk missing or a file: exit 2 and no docker call; a real directory runs (control)")
def _():
    for r in (nosdk, filesdk):
        assert r.rc == 2 and not r.dlog and not r.rec, (r.rc, len(r.dlog))
        assert "android-sdk" in " ".join(r.err), r.err
    assert main.rec["android-developer"] and main.rc == 0, "a valid --android-sdk is not accepted"

def head(r, n):
    return r.report(n).split("=== TRANSCRIPT ===\n")[0]
def body(r, n):
    t = r.report(n)
    assert "=== TRANSCRIPT ===\n" in t, "no transcript line in " + n
    return t.split("=== TRANSCRIPT ===\n", 1)[1]
def listed(text, prefix):
    lines = text.splitlines()
    at = [i for i, l in enumerate(lines) if l.startswith(prefix)]
    assert at, "no line beginning %r" % prefix
    out = [lines[at[0]]]
    for l in lines[at[0] + 1:]:
        if not l.strip() or l.startswith(("Hosts observed", "Addresses observed", "Network observation")): break
        out.append(l)
    return "\n".join(out)

@case("AC2: every published container gets -p 127.0.0.1::PORT and its host port is read with `docker port`")
def _():
    pub = [json.loads(l) for l in open(main.d + "/state/published")]
    got = {(image.split("@")[0], port) for _, image, port in pub}
    want = {("ghcr.io/example/cache", "8080"), ("n/j", "8080"), ("n/g", "9252")}
    assert got == want, got
    for cid, image, port in pub:
        assert ["port", cid, port + "/tcp"] in main.dlog, "no docker port for %s %s" % (image, port)
    runs = [c[:next(i for i, x in enumerate(c) if "@sha256:" in x)] for c in main.dlog if c[:2] == ["run", "-d"]]
    maps = [c[i + 1] for c in runs for i, x in enumerate(c) if x == "-p"]
    bad = [m for m in maps if not (m.startswith("127.0.0.1::") and m[len("127.0.0.1::"):].isdigit())]
    assert len(maps) == len(pub) and not bad, maps
@case("AC2: there is no --port option: passing it is a usage error and nothing is started")
def _():
    assert noport.rc == 2 and not noport.dlog and not noport.rec, (noport.rc, len(noport.dlog))
    assert "--port" in " ".join(noport.err), noport.err[-1:]
@case("AC3: --agent-timeout under --min-persona-seconds: every agent is blocking and none is started")
def _():
    assert not short.rec, "started: %s" % sorted(short.rec)
    assert short.rc == 1 and [short.verdict(n) for n in NAMES] == ["fail"] * 5
    for n in NAMES:
        r = short.report(n)
        assert "2 seconds" in r and "2.5 seconds" in r and "budget" not in r.lower(), "%s report: %r" % (n, r[:200])
        said = [l for l in short.err if n in l and "2 seconds" in l and "2.5 seconds" in l]
        assert said, "%s: no job log line with both limits: %s" % (n, short.err)
    assert not [l for l in short.err if "budget" in l.lower()], short.err
@case("AC2: a report that cannot be encrypted removes only its own .cms; that agent is blocking and the run fails")
def _():
    assert sorted(enc.rec) == sorted(NAMES), sorted(enc.rec)
    have = sorted(os.path.basename(f) for f in glob.glob(enc.d + "/out/*.cms"))
    others = [n for n in NAMES if n != "maven-jenkins-ci"]
    assert have == sorted(n + ".cms" for n in others), have
    for n in others:
        assert enc.report(n).startswith("VERDICT: pass") and enc.verdict(n) == "pass", n
    assert enc.verdict("maven-jenkins-ci") == "fail" and enc.rc == 1, enc.rc
    assert enc.err[-1] == "persona-uat: overall: fail", enc.err[-1]
@case("AC2: the capture sidecar is tshark from the capture image, on each agent's holder")
def _():
    caps = [c for c in main.dlog if c[:2] == ["run", "-d"] and "/usr/bin/tshark" in c]
    assert len(caps) == 5, len(caps)
    for c in caps:
        i = c.index("--entrypoint")
        assert c[i + 1] == "/usr/bin/tshark" and c[i + 2].startswith("n/n@sha256:"), c
        v = c[c.index("--network") + 1]
        assert v.startswith("container:") and v.endswith("-holder"), c
        args = c[i + 3:]
        assert args[args.index("-f") + 1] == (
            "(outbound and (ip6 or udp or icmp or (tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn))) "
            "or (inbound and udp and dst host 127.0.0.11)"), args
        assert args[args.index("-Y") + 1] == (
            "icmp or icmpv6 or not tcp or (tcp.flags.syn == 1 and tcp.flags.ack == 0)"), args
    assert len({c[c.index("--network") + 1] for c in caps}) == 5
    assert not any("tcpdump" in x for c in main.dlog for x in c)
@case("AC2: the report lists the DNS names and addresses of the capture rows, without reverse names, doc hosts "
      "and its own members")
def _():
    h = head(net, "gradle-platform-engineer")
    assert "Network observation incomplete" not in h, "a clean capture is reported incomplete"
    hosts = listed(h, "Hosts observed on the network")
    assert "example.net" in hosts and "cdn.observed.test" in hosts, h
    bare = listed(h, "Addresses observed on the network (flagged):")
    assert "no DNS name" not in h, h
    assert "203.0.113.7" in bare and "2001:db8::7" in bare, bare
    for k in ("docs.example.test", "in-addr.arpa", "ip6.arpa", "172.18.0.5", "127.0.0.11"):
        assert k not in h, k + " is listed"
    for n in NAMES:
        assert "Network observation incomplete" not in head(base, n), n
def incomplete(r, n):
    assert "Network observation incomplete: " in head(r, n), "%s: not reported incomplete" % n
@case("AC2: no `packets captured` line: network observation incomplete")
def _():
    incomplete(net, "maven-jenkins-ci")
@case("AC2: dropped packets: network observation incomplete")
def _():
    incomplete(net, "readme-evaluator")
@case("AC2: a row of two fields, of two addresses or of no address: network observation incomplete")
def _():
    incomplete(net, "on-call-engineer"); incomplete(net, "android-developer")
    for n in NAMES: incomplete(noaddr, n)
@case("AC2: no `Capturing on` line: network observation incomplete")
def _():
    driver = load_driver()
    rows = "127.0.0.11\t\texample.net\n203.0.113.7\t\t\n"
    heard = driver.parse_capture(rows, "Capturing on 'any'\n2 packets captured\n", False)["reason"]
    assert heard is None, "with the line: %r" % (heard,)
    reason = driver.parse_capture(rows, "2 packets captured\n", False)["reason"]
    assert isinstance(reason, str) and reason, "without the line: %r" % (reason,)
@case("AC2: the on-call agent's kubeconfig carries the certificate authority `kubectl config view` answered")
def _():
    kc = main.rec["on-call-engineer"]["kubeconfig"]
    assert kc and "dWF0LW1hcmtlci1jYQ==" in kc, "kubeconfig: %r" % (kc,)
@case("AC1: an answer with any key besides findings and tokens is refused: that agent is blocking")
def _():
    assert sorted(keys.rec) == sorted(NAMES), sorted(keys.rec)
    got = [keys.verdict(n) for n in NAMES]
    assert got == ["fail"] * 4 + ["pass"] and keys.rc == 1, got
@case("AC2: what the agent writes to its transcript and journal files is in its report: passing, failing, cut off")
def _():
    assert tr.verdict("gradle-platform-engineer") == "fail" and tr.verdict("maven-jenkins-ci") == "fail"
    assert tr.rec["maven-jenkins-ci"]["end"] is None and tr.verdict("readme-evaluator") == "pass"
    for n in NAMES:
        b = body(tr, n)
        assert "TRANSCRIPT-MARK " + n in b and "JOURNAL-MARK " + n in b, "%s: %r" % (n, b[:200])
        assert "STDERR-MARK" not in tr.report(n), "stderr is in the report of " + n
@case("AC2: the whole transcript file is kept, with no cut")
def _():
    got = [l for l in body(tr, "gradle-platform-engineer").splitlines() if l.startswith("line ")]
    assert got == ["line %06d of the whole transcript" % i for i in range(60000)], "%d of 60000 lines" % len(got)
@case("AC2: the transcript is scrubbed of the model name, JSON web tokens and sk- keys; a sha256 digest survives")
def _():
    b = body(tr, "gradle-platform-engineer")
    assert "jwt " in b and "key " in b, "the lines around the secrets are gone"
    for k in ("test-model-xyz", "eyJhbGciOiJSUzI1", "c2lnbmF0dXJl", "sk-ant_0123", "abcdefgh end"):
        assert k not in b, k + " is in the transcript"
    assert "sha256:" + "0123456789abcdef" * 4 in b, "the digest was blanked"

def decrypt(src):
    tmp = tempfile.mkdtemp(dir=W)
    env = dict(os.environ, PATH=W + "/ghbin:" + os.environ["PATH"], TMPDIR=tmp, FAKE_GH_SRC=src)
    r = subprocess.run(["bash", ROOT + "/bin/persona-uat-decrypt.sh", "12345", W + "/test.key"], env=env,
                       capture_output=True, text=True, timeout=60)
    return r, tmp
def refused(src, what):
    r, tmp = decrypt(src)
    assert r.returncode != 0 and r.stderr.strip() and "decrypted into" not in r.stdout, what + " is accepted"
    assert not os.listdir(tmp), "%s leaves %s" % (what, os.listdir(tmp))
def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)
os.makedirs(W + "/ghbin", exist_ok=True)
with open(W + "/ghbin/gh", "w") as fh:
    fh.write('#!/usr/bin/env bash\nwhile [ $# -gt 0 ]; do [ "$1" = --dir ] && d=$2; shift; done\n'
             'cp "$FAKE_GH_SRC"/*.cms "$d"/\n')
os.chmod(W + "/ghbin/gh", 0o755)
@case("decrypt: the driver's DER reports are decrypted into a printed directory, mode 700, files 600")
def _():
    r, tmp = decrypt(main.d + "/out")
    assert r.returncode == 0, "exit %d: %s" % (r.returncode, r.stderr)
    said = [l for l in r.stdout.splitlines() if l.startswith("decrypted into ")]
    assert said, r.stdout
    out = said[0][len("decrypted into "):]
    assert os.path.dirname(out) == tmp and mode(out) == 0o700, (out, oct(mode(out)))
    for n in NAMES:
        f = "%s/%s.txt" % (out, n)
        assert open(f).read() == main.report(n).replace("\r\n", "\n") and mode(f) == 0o600, (n, oct(mode(f)))
@case("decrypt: only DER is accepted, and only a persona report; otherwise a message and no directory left")
def _():
    main.report("readme-evaluator")
    pem = tempfile.mkdtemp(dir=W)
    subprocess.run(["openssl", "cms", "-cmsout", "-inform", "DER", "-in", main.d + "/out/readme-evaluator.cms",
                    "-outform", "PEM", "-out", pem + "/readme-evaluator.cms"], check=True, capture_output=True)
    refused(pem, "a PEM file")
    for payload in ("hello\n=== TRANSCRIPT ===\n", "VERDICT: pass\nno transcript line\n"):
        bad = tempfile.mkdtemp(dir=W)
        subprocess.run(["openssl", "cms", "-encrypt", "-binary", "-aes256", "-outform", "DER", "-out",
                        bad + "/x.cms", W + "/test.pem"], input=payload.encode(), check=True, capture_output=True)
        refused(bad, repr(payload))
sys.exit(1 if fails else 0)
PY
python3 "$work/cases.py" "$work" "$root"
