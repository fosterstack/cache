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
echo "# README" >"$repo/README.md"; echo "install" >"$repo/docs/install.md"; echo "gradle" >"$repo/docs/gradle.md"
echo "UNRELEASED" >"$repo/docs/next-release-notes.md"
hex() { printf "$1%.0s" $(seq 64); }
IMG="ghcr.io/example/cache@sha256:$(hex a)"
cat >"$work/tools.json" <<JSON
{"capture": "n/n@sha256:$(hex b)", "cosign": "n/c@sha256:$(hex 5)", "gitlab-runner": "n/g@sha256:$(hex 2)",
 "gradle": "n/gr@sha256:$(hex 7)", "jenkins": "n/j@sha256:$(hex 1)", "kind": "n/k@sha256:$(hex 3)",
 "kubectl": "n/kc@sha256:$(hex 6)", "maven": "n/m@sha256:$(hex 8)", "shell": "n/s@sha256:$(hex 4)"}
JSON
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/test.key" -out "$work/test.pem" -subj "/CN=uat-test" -days 2 >/dev/null 2>&1

cat >"$work/hostbin/kind" <<'SH'
#!/usr/bin/env bash
if [ "$1 $2" = "create cluster" ]; then
  while [ $# -gt 0 ]; do [ "$1" = --kubeconfig ] && kc=$2; shift; done
  printf 'clusters:\n- cluster:\n    server: https://127.0.0.1:6443\n    certificate-authority-data: Q0E=\n' >"$kc"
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
if "token" in a:
    d = int(a[a.index("--duration") + 1].rstrip("s"))
    b = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    print(b({"alg": "none"}) + "." + b({"iat": int(time.time()), "exp": int(time.time()) + d}) + ".x")
SH
chmod +x "$work/hostbin/"*

# the endpoint: /metrics exposes the counter, every other request counts
cat >"$work/endpoint.py" <<'PY'
import http.server, sys
n = [0]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path.startswith("/metrics"):
            body = ("# TYPE fscache_http_requests_total counter\nfscache_http_requests_total{method=\"GET\",status=\"200\"} %d\n" % n[0]).encode()
        else:
            n[0] += 1; body = b"ok"
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY

# the fake docker: logs every call; `run -d -p 127.0.0.1:H:C` starts a server on H; the rest answers as a quiet daemon
cat >"$work/docker.tmpl" <<'PY'
#!/usr/bin/env python3
import json, os, re, subprocess, sys, uuid
S = "__STATE__"
a = sys.argv[1:]
os.makedirs(S + "/pids", exist_ok=True); os.makedirs(S + "/names", exist_ok=True)
with open(S + "/log", "a") as fh:
    fh.write(json.dumps(a) + "\n")
cid = "c" + uuid.uuid4().hex[:11]
if a[:2] == ["run", "-d"]:
    j = " ".join(a)
    m = re.search(r"-p 127\.0\.0\.1:(\d+):\d+", j)
    if m:
        p = subprocess.Popen([sys.executable, "__ENDPOINT__", m.group(1)], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        open(S + "/pids/" + cid, "w").write(str(p.pid))
        net = re.search(r"--network (\S+) --network-alias endpoint", j)
        if net:
            open(S + "/names/" + net.group(1), "w").write(m.group(1))
    print(cid)
elif a[:1] == ["inspect"]:
    print("172.18.0.5 " if "NetworkSettings" in " ".join(a) else "true")
elif a[:1] == ["rm"]:
    for c in a[2:]:
        try: os.kill(int(open(S + "/pids/" + c).read()), 9)
        except Exception: pass
elif a[:1] == ["logs"]:
    print("listening on any, link-type LINUX_SLL2\n0 packets captured\n0 packets received by filter\n0 packets dropped by kernel")
PY
sed -i "s#__ENDPOINT__#$work/endpoint.py#" "$work/docker.tmpl"

# the stub agent: records its request, argv, environment, token file and run window; makes one counted request;
# sleeps plan[persona].sleep seconds (sampling its token file); answers a break when plan[persona].block
cat >"$work/stub.py" <<'PY'
import hashlib, json, os, stat, sys, time, urllib.request
case, rest = sys.argv[1], sys.argv[2:]
req = json.loads(sys.stdin.read())
plan = json.load(open(case + "/plan.json"))
p = plan.get(req["persona"], plan.get("*", {}))
tf = os.environ.get("ANTHROPIC_IDENTITY_TOKEN_FILE")
docs = {}
for d, _, fs in os.walk(req["docs_dir"]):
    for f in fs:
        docs[os.path.relpath(os.path.join(d, f), req["docs_dir"])] = hashlib.sha256(open(os.path.join(d, f), "rb").read()).hexdigest()
rec = {"req": req, "argv": rest, "start": time.time(), "end": None, "last": time.time(), "docs": docs,
       "env": sorted(os.environ), "token_file": tf, "token_values": [],
       "token_mode": oct(stat.S_IMODE(os.stat(tf).st_mode)) if tf and os.path.exists(tf) else None}
os.makedirs(case + "/rec", exist_ok=True)
def save():
    json.dump(rec, open(case + "/rec/tmp-" + req["persona"], "w"))
    os.replace(case + "/rec/tmp-" + req["persona"], case + "/rec/" + req["persona"] + ".json")
net = rest[rest.index("--network") + 1].split(":", 1)[1].rsplit("-holder", 1)[0]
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
f = {"kind": "break", "case": 1, "text": "stub break"} if p.get("block") else {"kind": "tried", "case": 1, "text": "stub tried"}
print(json.dumps({"findings": [f], "tokens": p.get("tokens", 5), "transcript": "stub transcript"}))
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
            open(hits_file, "a").write(json.dumps({"auth": self.headers.get("Authorization"), "path": self.path}) + "\n")
            mine = n[0]
        if open(mode_file).read().strip() == "500":
            self.send_response(500); self.send_header("Content-Length", "0"); self.end_headers(); return
        body = json.dumps({"value": "tok-%d" % mine}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
open(port_file, "w").write(str(srv.server_address[1]))
srv.serve_forever()
PY
echo ok >"$work/oidc.mode"; : >"$work/oidc.hits"
python3 "$work/oidc.py" "$work/oidc.port" "$work/oidc.hits" "$work/oidc.mode" &
echo $! >"$work/oidc.pid"
for _ in $(seq 50); do [ -s "$work/oidc.port" ] && break; sleep 0.1; done
oidc_url="http://127.0.0.1:$(cat "$work/oidc.port")/token?api-version=2.0"

# --port needs port, port+1 and port+2 free
port=$(python3 - <<'PY'
import random, socket
while True:
    b = random.randrange(20000, 29000); ss = []
    try:
        for i in range(3):
            s = socket.socket(); s.bind(("127.0.0.1", b + i)); ss.append(s)
        print(b); break
    except OSError: pass
PY
)
# --android-sdk is new: today's driver does not know it, so the runs pass it only when --help lists it, and the
# checks then fail on what is missing (the fifth agent) instead of every run ending in a usage error
sdkarg=(); renew=(); help=$(python3 "$driver" --help 2>&1)
grep -q -- --android-sdk <<<"$help" && sdkarg=(--android-sdk "$work/sdk")
grep -q -- --identity-renew-seconds <<<"$help" && renew=(--identity-renew-seconds 1)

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
    --port "$port" --ready-timeout 20 --agent-timeout 60 --min-persona-seconds 1 --settle-quiet 0.3 --settle-max 5 \
    "${sdkarg[@]}" "$@" >"$d/stdout" 2>"$d/stderr" || rc=$?
  t1=$(date +%s.%N); echo "$rc" >"$d/rc"; echo "$t0 $t1" >"$d/time"
}

# sanity: one agent blocks at once, the rest run; no token variables
run base '{"gradle-platform-engineer":{"block":true},"*":{"sleep":2}}' -- --job-budget 600
# every case of AC1, AC2, AC4, AC5: five agents side by side, each with its own identity token, renewed every second
run main '{"gradle-platform-engineer":{"sleep":3.5,"tokens":1000000000},"*":{"sleep":3.5}}' \
  ACTIONS_ID_TOKEN_REQUEST_URL="$oidc_url" ACTIONS_ID_TOKEN_REQUEST_TOKEN=REQ-TOKEN \
  GITHUB_STEP_SUMMARY="$work/main.summary" -- "${renew[@]}"
# no token budget: a garbage value is no refusal
run garb '{"*":{}}' PERSONA_UAT_TOKEN_BUDGET=garbage -- 
# time limits: --agent-timeout 3, readme-evaluator --evaluator-seconds 1; the stubs would sleep 8
run tmo '{"*":{"sleep":8}}' -- --agent-timeout 3 --evaluator-seconds 1
run bud '{"*":{"sleep":30}}' -- --job-budget 10 --evaluator-seconds 100
run min '{"*":{"sleep":1}}' -- --job-budget 2 --min-persona-seconds 5
# a failing first mint
cp "$work/oidc.hits" "$work/main/hits"; echo 500 >"$work/oidc.mode"; : >"$work/oidc.hits"
run oidc500 '{"*":{"sleep":1}}' ACTIONS_ID_TOKEN_REQUEST_URL="$oidc_url" ACTIONS_ID_TOKEN_REQUEST_TOKEN=REQ-TOKEN -- 
cp "$work/oidc.hits" "$work/oidc500/hits"; echo ok >"$work/oidc.mode"
# --android-sdk missing, and a file
sdkarg=()
run nosdk '{"*":{}}' -- --android-sdk "$work/does-not-exist"
echo x >"$work/sdkfile"
run filesdk '{"*":{}}' -- --android-sdk "$work/sdkfile"
echo "$work/main/out" >/dev/null

cat >"$work/cases.py" <<'PY'
import glob, json, os, re, subprocess, sys
W = sys.argv[1]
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

# harness: the fake docker, endpoint and decryption work (these pass on the four agents of today's driver too)
@case("harness: a run writes a decryptable report for gradle, maven, readme and on-call, and their pass/fail lines")
def _():
    for n in NAMES[:4]:
        assert base.report(n).startswith("VERDICT:"), n
    assert base.verdict("gradle-platform-engineer") == "fail"
    assert [base.verdict(n) for n in NAMES[1:4]] == ["pass"] * 3
    assert base.rc == 1 and base.err[-1] == "persona-uat: overall: fail", (base.rc, base.err[-1])

# AC1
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
        k = sorted(main.rec[n]["req"]); want = sorted("persona instructions docs_dir endpoint image model tools".split())
        assert k == want, "%s: %s" % (n, k)

# AC2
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

# AC3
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
@case("AC3: --agent-timeout cuts an agent that sleeps longer; it is blocking; the others still end")
def _():
    for n in ("gradle-platform-engineer", "maven-jenkins-ci", "on-call-engineer", "android-developer"):
        assert tmo.rec[n]["end"] is None and 2.5 <= tmo.span(n) <= 6.5, (n, tmo.span(n))
        assert tmo.verdict(n) == "fail", n
    assert tmo.rc == 1 and sorted(tmo.rec) == sorted(NAMES)
@case("AC3: readme-evaluator is cut at --evaluator-seconds when that is under --agent-timeout")
def _():
    s = tmo.span("readme-evaluator")
    assert s < 2.5 and tmo.verdict("readme-evaluator") == "fail", s
@case("AC3: an agent is never given more than what is left of --job-budget")
def _():
    for n in NAMES:
        left = 10 - (bud.rec[n]["start"] - bud.t0)      # what --job-budget 10 had left when this window opened
        assert bud.rec[n]["end"] is None and bud.span(n) <= left + 2, (n, bud.span(n), left)
@case("AC3: an agent that cannot get --min-persona-seconds is blocking and never started")
def _():
    assert not mn.rec, "started: %s" % sorted(mn.rec)
    assert mn.rc == 1 and [mn.verdict(n) for n in NAMES] == ["fail"] * 5

# AC4
def toks(n): return main.rec[n]["token_values"]
@case("AC4: the driver asks the endpoint with audience https://api.anthropic.com and the bearer header")
def _():
    hits = [json.loads(l) for l in open(W + "/main/hits")]
    assert hits, "the identity endpoint was never asked"
    assert all(h["auth"] == "bearer REQ-TOKEN" and "audience=https://api.anthropic.com" in h["path"]
                        and h["path"].startswith("/token?api-version=2.0&") for h in hits), hits[:1]
@case("AC4: each agent has its own token file (ANTHROPIC_IDENTITY_TOKEN_FILE), mode 0600, outside every sandbox, gone after the run")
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

# AC5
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
sys.exit(1 if fails else 0)
PY
python3 "$work/cases.py" "$work"
