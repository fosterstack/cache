#!/usr/bin/env bash
# proves: REQ-UAT-001-AC1, REQ-UAT-001-AC2, REQ-UAT-001-AC4, REQ-UAT-001-AC5
# The persona agent (bin/persona-uat-agent.py) and its model provider (bin/persona-uat-provider.py), proved with a FAKE
# provider and a fake `docker` that really runs the shell action inside the directory it was given: the loop stops at the
# owner's token budget (counted across ALL calls, never calling the model again once reached: a runaway stop, not a
# suggestion); every shell action runs in the digest-pinned shell image with exactly one mount (the sandbox of public
# docs), no privilege, no inherited credentials, so the only thing the sandbox holds is the public docs (the instructions forbid source; host
# networking is accepted, so nothing here ENFORCES it: the driver flags non-doc hosts in the report); a provider that fails or
# answers outside the protocol fails the agent (the driver then counts that persona as blocking); the owner's model
# reaches the provider and no model name is written in the agent or its output.
# Contracts the tests pin:
#   persona-uat-agent.py --docker CMD --tools FILE --label persona-uat=<uuid> [--provider-cmd CMD] [--shell-timeout S] [--max-steps N]
#     stdin: the driver's request JSON; stdout: {"findings":[...],"tokens":N,"transcript":str,"commands":[str]}
#   provider: ONE persistent process per persona, started lazily at the first model call, speaking newline-delimited JSON: one request line on stdin
#     {"model","system","messages":[{"role","content"}]} -> one answer line on stdout {"usage":{"tokens":N},
#     "action":{"type":"shell","command":str} | {"type":"shell","tool":NAME,"command":str} (tool shell only) |
#              {"type":"shell","tool":NAME,"args":[str,...]} (any other tool) | {"type":"finish","findings":[...]}}
#   DELTAS (advisor 0207/0208; step 6, tests first):
#   (2) per-action tool images: the agent reads the tools file (--tools; replaces --shell-image). A shell action may carry `tool`, the NAME of
#       an action tool of that file (shell, cosign, kubectl, gradle, maven; absent = shell). Every action runs as
#       docker run --rm --network container:<holder> -v <sandbox>:/work -w /work <that tool's digest> [sh -c <command> | <args...>] with FIXED options:
#       `command` runs under `sh -c` only for the shell tool, `args` (a list) is exec'd as the image's own arguments for the others; whatever the
#       model types stays AFTER the image. An unknown tool name (not an entry, a digest reference, a different case, a service entry such as
#       kind/jenkins/gitlab-runner) is refused: never executed, the model is told, the persona carries on. A bad tools file fails the agent.
#   (3) the answer carries `commands`: what the persona ran (shell: the command; other tools: the tool name and its args joined by spaces), in
#       order, executed actions only (a refused one was never run); the driver derives the report's outside-hosts line from it.
#   (4) the agent no longer decides whether the endpoint was contacted: that is the driver's metrics proof; no `reached` finding here.
#   persona-uat-provider.py: the real provider, over the Anthropic Python SDK (faked here on PYTHONPATH).
set -euo pipefail
# FIXTURE PORTS are chosen per run (free ones, the endpoint's three consecutive: base, base+1, base+2) so this suite and the others can run side by side: the script rewrites its own
# port literals into a private copy and runs that
if [ -z "${PERSONA_TEST_PORTS:-}" ]; then
  export PERSONA_TEST_ROOT=$(cd "$(dirname "$0")/.." && pwd)
  ports=$(python3 - <<'PYP'
import random, socket
def free(p):
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", p)); return True
    except OSError:
        return False
    finally:
        s.close()
while True:
    b = random.randrange(20000, 29000)
    rest = random.sample(range(29100, 31000), 3)
    if all(free(x) for x in (b, b + 1, b + 2, *rest)):
        print(b, *rest); break
PYP
)
  set -- $ports
  me=$(mktemp "${TMPDIR:-/tmp}/persona-test-XXXXXX")
  perl -pe "s/\\b18080\\b/$1/g; s/\\b18081\\b/$(($1+1))/g; s/\\b18082\\b/$(($1+2))/g; s/\\b18090\\b/$2/g; s/\\b18099\\b/$3/g; s/\\b18123\\b/$4/g; s/PERSONA_TEST_PORTS:-/PERSONA_TEST_PORTS:-/" "$0" >"$me"
  rc=0; PERSONA_TEST_PORTS=1 bash "$me" "$@" || rc=$?
  rm -f "$me"; exit $rc
fi
root=${PERSONA_TEST_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
agent="$root/bin/persona-uat-agent.py"
provider="$root/bin/persona-uat-provider.py"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
pass=0 failn=0
ok()   { pass=$((pass+1)); echo "ok   $1"; }
bad()  { failn=$((failn+1)); echo "FAIL $1"; }
CASE=""
check() { if "$@" >/dev/null 2>&1; then ok "$CASE"; else bad "$CASE"; fi; }
none_match() { local re=$1; shift; local p; for p in "$@"; do [ -e "$p" ] || return 2; done; local rc=0; grep -rqE "$re" "$@" || rc=$?; [ "$rc" -eq 1 ]; }
SHL="docker.io/library/debian@sha256:$(printf '4%.0s' $(seq 64))"
LABEL="persona-uat=11111111-2222-3333-4444-555555555555"      # one fresh uuid per persona, from the driver: every container the agent starts carries it
CSG="gcr.io/projectsigstore/cosign@sha256:$(printf '5%.0s' $(seq 64))"
KCT="registry.k8s.io/kubectl@sha256:$(printf '6%.0s' $(seq 64))"
GRD="docker.io/library/gradle@sha256:$(printf '7%.0s' $(seq 64))"
MVN="docker.io/library/maven@sha256:$(printf '8%.0s' $(seq 64))"
JEN="docker.io/jenkins/jenkins@sha256:$(printf '1%.0s' $(seq 64))"
GLR="docker.io/gitlab/gitlab-runner@sha256:$(printf '2%.0s' $(seq 64))"
KND="docker.io/kindest/node@sha256:$(printf '3%.0s' $(seq 64))"
cat >"$work/tools.json" <<EOF
{"capture": "docker.io/nicolaka/netshoot@sha256:$(printf 'b%.0s' $(seq 64))", "cosign": "$CSG", "gitlab-runner": "$GLR", "gradle": "$GRD", "jenkins": "$JEN", "kind": "$KND", "kubectl": "$KCT", "maven": "$MVN", "shell": "$SHL"}
EOF

# fake provider, in SERVE mode like the real one: reads one request line at a time from stdin and answers each with one line on stdout until stdin closes. It pops the next
# scripted answer (by the number of requests logged so far, across restarts), and records each call's stdin, its own pid and the credential it can see. fp.starts gets one line per
# process START, fp.eof one line when stdin closed on it, fp.child the pid of a grandchild a step asked for. Step keys: stderr, sleep, spawn, exit, close (close stdout, exit 0, no answer), raw.
cat >"$work/fp.py" <<'PY'
import json, os, subprocess, sys, time
case = sys.argv[1]
plan = json.load(open(os.path.join(case, "plan.json")))
log = os.path.join(case, "fp.log")
with open(os.path.join(case, "fp.starts"), "a") as fh:
    fh.write("%d\n" % os.getpid())
for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    n = sum(1 for _ in open(log)) if os.path.exists(log) else 0
    with open(log, "a") as fh:
        fh.write(json.dumps({"req": req, "key": os.environ.get("ANTHROPIC_API_KEY"), "env": sorted(os.environ), "pid": os.getpid()}) + "\n")
    step = plan[min(n, len(plan) - 1)]
    if step.get("stderr"):
        sys.stderr.write(step["stderr"] + "\n")
        sys.stderr.flush()
    if step.get("spawn"):
        open(os.path.join(case, "fp.child"), "w").write("%d\n" % subprocess.Popen(["sleep", "120"]).pid)
    if step.get("sleep"):
        time.sleep(step["sleep"])
    if step.get("exit"):
        sys.exit(step["exit"])
    if step.get("close"):
        sys.stdout.close(); sys.exit(0)
    if "raw" in step:
        sys.stdout.write(step["raw"] + "\n"); sys.stdout.flush(); continue
    print(json.dumps(step), flush=True)
with open(os.path.join(case, "fp.eof"), "a") as fh:
    fh.write("eof\n")
PY
# fake docker: logs argv and the environment NAMES it was started with; what follows the image digest decides: `sh -c CMD` runs CMD in the -v
# host directory, anything else is a tool's own arguments (an exec: distroless images have no sh) and is echoed back as TOOLARGS:<json>
cat >"$work/docker.tmpl" <<'PY'
#!/usr/bin/env python3
import json, os, subprocess, sys
a = sys.argv[1:]
LOG = "__LOG__"
open(LOG, "a").write(json.dumps({"argv": a, "env": sorted(os.environ)}) + "\n")
REG = os.path.join(os.path.dirname(LOG), "containers")     # daemon-managed containers: they outlive a killed docker client until rm -f / stop / kill names them
if a[0] == "ps":
    lab = next((x[len("label="):] for x in a if x.startswith("label=")), None)
    if os.path.isdir(REG):
        for f in sorted(os.listdir(REG)):
            if open(os.path.join(REG, f)).read().strip() == lab:
                print(f)
    sys.exit(0)
if a[0] in ("rm", "stop", "kill"):
    for x in a[1:]:
        if os.path.exists(os.path.join(REG, x)):
            os.remove(os.path.join(REG, x))
    sys.exit(0)
host = next(x.split(":")[0] for i, x in enumerate(a) if i and a[i - 1] == "-v")
img = next((i for i, x in enumerate(a) if "@sha256:" in x), None)
rest = a[img + 1:] if img is not None else []
repo = a[img] if img is not None else ""
os.makedirs(REG, exist_ok=True)
cid = "c-%d" % os.getpid()
open(os.path.join(REG, cid), "w").write(a[a.index("--label") + 1] if "--label" in a else "")      # the container exists from here until its client returns normally
def done():
    if os.path.exists(os.path.join(REG, cid)):
        os.remove(os.path.join(REG, cid))
if not (len(rest) == 3 and rest[:2] == ["sh", "-c"]):
    # MODEL of the images' entrypoints (the exact exit status and text of a real digest's failure cannot be checked offline; the program-first convention is what is pinned): gradle (CMD ["gradle"], no ENTRYPOINT) and maven (ENTRYPOINT mvn-entrypoint.sh which exec's "$@", CMD ["mvn"]) take the
    # PROGRAM as the first argument; cosign (ENTRYPOINT ["/ko-app/cosign"]) and kubectl (ENTRYPOINT ["/bin/kubectl"]) take the SUBCOMMAND (a leading
    # program name is an unknown command). Arguments replace CMD, so a first argument that is not the program cannot run.
    for k, v in {"/gradle@": "gradle", "/maven@": "mvn"}.items():
        if k in repo and rest and rest[0] != v:
            sys.stderr.write('docker: Error response from daemon: failed to create task: exec: "%s": executable file not found in $PATH\n' % rest[0]); done(); sys.exit(127)
    for k, v in {"/cosign@": "cosign", "/kubectl@": "kubectl"}.items():
        if k in repo and rest and rest[0] == v:
            sys.stderr.write('Error: unknown command "%s" for "%s"\n' % (v, v)); done(); sys.exit(1)
    if "--fake-write" in rest:          # a tool image creating a file in the shared sandbox (as whatever uid it runs as)
        i = rest.index("--fake-write"); name, content = rest[i + 1], rest[i + 2]
        os.makedirs(os.path.dirname(os.path.join(host, name)) or host, exist_ok=True)
        open(os.path.join(host, name), "w").write(content + "\n"); done(); sys.exit(0)
    if "--fake-read" in rest:           # ... and one reading a file another tool created
        f = os.path.join(host, rest[rest.index("--fake-read") + 1])
        if not os.path.exists(f):
            sys.stderr.write("no such file\n"); done(); sys.exit(1)
        sys.stdout.write(open(f).read()); done(); sys.exit(0)
    sys.stdout.write("TOOLARGS:" + json.dumps(rest) + "\n"); done(); sys.exit(0)
if "/cosign@" in repo or "/kubectl@" in repo:       # distroless images have no shell: a tool run through sh -c fails like the real image
    sys.stderr.write('docker: Error response from daemon: exec: "sh": executable file not found in $PATH\n'); done(); sys.exit(127)
cmd = rest[2]
try:
    p = subprocess.run(["sh", "-c", cmd], cwd=host, capture_output=True, text=True, timeout=60)
    sys.stdout.write(p.stdout); sys.stderr.write(p.stderr); done(); sys.exit(p.returncode)
except subprocess.TimeoutExpired:
    done(); sys.exit(124)
PY
chmod +x "$work/docker.tmpl"

# agent <case> <plan-json> [agent flags...]  (env BUDGET, MODEL); sets rc; per-case dir $work/<case>/{sandbox,out.json}
agent() {
  local name=$1 plan=$2; shift 2
  local d="$work/$name"; mkdir -p "$d/sandbox"; echo "README" >"$d/sandbox/README.md"; echo "$plan" >"$d/plan.json"
  : >"$d/fp.log"; : >"$d/fp.starts"; rm -f "$d/fp.eof" "$d/fp.child"; : >"$d/fd.log"; sed "s#__LOG__#$d/fd.log#" "$work/docker.tmpl" >"$d/docker"; chmod +x "$d/docker"
  printf '{"persona":"readme-evaluator","instructions":"You are an evaluator with only the README and ten minutes.","docs_dir":"%s","endpoint":"%s","image":"x@sha256:%s","model":"%s","token_budget":%s,"tools":{}}' \
    "$d/sandbox" "${ENDPOINT:-http://127.0.0.1:18080}" "$(printf 'a%.0s' $(seq 64))" "${MODEL:-MODEL-AGENT-X}" "${BUDGET:-400000}" >"$d/req.json"
  rc=0
  env ANTHROPIC_API_KEY=SECRET-MODEL-KEY GITHUB_TOKEN=SECRET-GH GITHUB_REPOSITORY=x/y RUNNER_TEMP=/r ACTIONS_CACHE_URL=http://c.invalid \
    GH_TOKEN=SECRET-GH2 AWS_SECRET_ACCESS_KEY=SECRET-AWS SOME_UNKNOWN_SECRET=SECRET-UNK AWS_SESSION_TOKEN=SECRET-AWS2 GH_ENTERPRISE_TOKEN=SECRET-GHE \
    python3 "$agent" --docker "$d/docker" --tools "${TOOLSFILE:-$work/tools.json}" --provider-cmd "python3 $work/fp.py $d" ${NOLABEL-"--label"} ${NOLABEL-"${LABELARG-$LABEL}"} --network "${NET-container:persona-uat-0a1b2c3d-holder}" "$@" \
    <"$d/req.json" >"$d/out.json" 2>"$d/err.txt" || rc=$?
}
calls() { wc -l <"$work/$1/fp.log" | tr -d ' '; }
starts() { wc -l <"$work/$1/fp.starts" | tr -d ' '; }
# every provider process the case started is gone (killed or exited), and so is a grandchild it spawned: nothing leaks past the agent
nothing_left() { local f p; for f in "$work/$1/fp.starts" "$work/$1/fp.child"; do [ -e "$f" ] || continue; while read -r p; do ! kill -0 "$p" 2>/dev/null || return 1; done <"$f"; done; }

# --- AC5: the budget is a hard, cumulative stop; 15% of it is RESERVED for one forced final `finish` call --------------------
# (step 8 round 1, Sonnet B3): the loop works while used < 85% of the budget, then asks ONCE for a finish ("report your findings so far"). A
# model that finishes then keeps its findings; one that does not (another action, a failing provider) is BLOCKING ("did not finish within its
# budget"), never a quiet pass. The tokens are the provider's own numbers, summed per call (never recomputed from the resent history).
STEPS='[{"usage":{"tokens":400},"action":{"type":"shell","command":"echo step"}}]'
BUDGET=1000 agent cap "$STEPS"
CASE="a model that never finishes is worked until 85% of the budget (3 calls at 400 tokens: 800 < 850, then 1200), asked ONCE more to finish (the 4th, forced call), and never called again"
check test "$rc" -eq 0 -a "$(calls cap)" -eq 4
CASE="the answer reports the provider's own tokens (1600 across the 4 calls), keeps the transcript of the three executed steps (the forced call's non-finish answer is never executed), and is BLOCKING: did not finish within its budget"
check python3 - "$work/cap/out.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert a["tokens"] == 1600, a
assert any(f["kind"] == "blocking" and "did not finish within its budget" in f["text"] for f in a["findings"]), a
assert a["transcript"].count("$ echo step") == 3, a["transcript"]
PY
CASE="the forced call is a request to FINISH: its last message names the token budget and asks for a finish action with the findings so far, and it is the only such message"
check python3 - "$work/cap/fp.log" <<'PY'
import json, sys
calls = [json.loads(l)["req"] for l in open(sys.argv[1])]
last = calls[-1]["messages"][-1]["content"].lower()
assert "token budget" in last and "finish" in last and "findings so far" in last, last
for c in calls[:-1]:
    assert "findings so far" not in json.dumps(c["messages"][-1]).lower()
PY
# --- one provider process per persona (the identity token is exchanged once per provider process, so the agent must not start one per call) ----------------------------------------
CASE="a persona with 4 model calls (3 work calls and the forced finish call) started exactly ONE provider process: one start, one pid in every request's log row"
check test "$(starts cap)" -eq 1 -a "$(python3 -c 'import json,sys; print(len({json.loads(l)["pid"] for l in open(sys.argv[1])}))' "$work/cap/fp.log")" -eq 1
CASE="at the end of the loop the provider's stdin was closed (the provider saw end of input) and no provider process is left"
check test -s "$work/cap/fp.eof"
check nothing_left cap
agent oneproc '[{"usage":{"tokens":1},"action":{"type":"shell","command":"echo a"}},{"usage":{"tokens":1},"action":{"type":"shell","tool":"nosuchtool","args":["x"]}},{"usage":{"tokens":1},"action":{"type":"shell","command":"echo b"}},{"usage":{"tokens":1},"action":{"type":"finish","findings":[]}}]'
CASE="a persona that finishes by itself (4 calls, one of them a refused tool) also used one provider process, saw it closed at the end, and left none"
check test "$rc" -eq 0 -a "$(calls oneproc)" -eq 4 -a "$(starts oneproc)" -eq 1 -a -s "$work/oneproc/fp.eof"
check nothing_left oneproc
CASE="the provider is started lazily: a persona that fails before its first model call (a bad tools file) never starts one"
TOOLSFILE="$work/no-such-tools-lazy.json" agent lazy '[{"usage":{"tokens":1},"action":{"type":"finish","findings":[]}}]'
check test "$rc" -ne 0 -a "$(starts lazy)" -eq 0
agent provclose '[{"usage":{"tokens":1},"action":{"type":"shell","command":"echo a"}},{"close":1}]'
CASE="a provider that closes its stdout without an answer fails the agent closed (non-zero, nothing on stdout, the provider failure in stderr), makes no further call, and leaves no process"
check test "$rc" -ne 0 -a ! -s "$work/provclose/out.json" -a "$(calls provclose)" -eq 2
check grep -q 'persona-uat-agent: the provider' "$work/provclose/err.txt"
check nothing_left provclose
agent provsleep '[{"usage":{"tokens":1},"action":{"type":"shell","command":"echo a"}},{"sleep":60,"spawn":1,"usage":{"tokens":1},"action":{"type":"finish","findings":[]}}]' --provider-timeout 2
CASE="a provider that does not answer within --provider-timeout is killed with its whole process group (its own child too): the agent raises 'the provider failed', prints no answer, makes no further call"
check test "$rc" -ne 0 -a ! -s "$work/provsleep/out.json" -a "$(calls provsleep)" -eq 2 -a "$(starts provsleep)" -eq 1
check grep -q 'persona-uat-agent: the provider failed' "$work/provsleep/err.txt"
check test -s "$work/provsleep/fp.child"
check nothing_left provsleep
agent provdie '[{"usage":{"tokens":1},"action":{"type":"shell","command":"echo a"}},{"spawn":1,"exit":3,"stderr":"provider died"}]'
CASE="a provider that exits non-zero mid-persona (exit 3): 'the provider failed (exit 3)' with its stderr kept, no answer, no call after it, no process left (a child it spawned too)"
check test "$rc" -ne 0 -a ! -s "$work/provdie/out.json" -a "$(calls provdie)" -eq 2
check grep -q 'persona-uat-agent: the provider failed (exit 3): provider died' "$work/provdie/err.txt"
check nothing_left provdie
BUDGET=1200 agent capexact "$STEPS"
CASE="1200 tokens spent against a 1200 budget: no more work calls, exactly one forced finish call (4 in all), never a 5th"
check test "$(calls capexact)" -eq 4
BUDGET=500 agent capone '[{"usage":{"tokens":900},"action":{"type":"shell","command":"echo only"}}]'
CASE="a single call that blows through the budget is followed by exactly one forced finish call (2 calls)"
check test "$(calls capone)" -eq 2
BUDGET=1000 agent capres '[{"usage":{"tokens":450},"action":{"type":"shell","command":"echo step"}}]'
CASE="the reserve is 15%: at 900 of 1000 tokens (past 850) the loop stops working and makes the forced finish call: 2 work calls + 1 forced = 3, not a 3rd work call"
check test "$(calls capres)" -eq 3
check python3 - "$work/capres/out.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert a["transcript"].count("$ echo step") == 2, a["transcript"]
PY
BUDGET=1000 agent capfin '[{"usage":{"tokens":400},"action":{"type":"shell","command":"echo step"}},{"usage":{"tokens":400},"action":{"type":"shell","command":"echo step"}},
               {"usage":{"tokens":400},"action":{"type":"shell","command":"echo step"}},{"usage":{"tokens":100},"action":{"type":"finish","findings":[{"kind":"blocking","text":"step 2 fails as written (seen at step 2)"}]}}]'
CASE="a model that DOES finish when forced keeps what it observed: its findings are returned as they are (no extra 'did not finish' finding), the forced call's tokens are counted (1300), and the transcript marks the forced finish"
check python3 - "$work/capfin/out.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert a["findings"] == [{"kind": "blocking", "text": "step 2 fails as written (seen at step 2)"}], a
assert a["tokens"] == 1300, a
assert "forced" in a["transcript"].lower() and "[finish]" in a["transcript"], a["transcript"]
PY
BUDGET=1000 agent capfail '[{"usage":{"tokens":400},"action":{"type":"shell","command":"echo step"}},{"usage":{"tokens":400},"action":{"type":"shell","command":"echo step"}},
               {"usage":{"tokens":400},"action":{"type":"shell","command":"echo step"}},{"exit":1,"stderr":"provider down"}]'
CASE="a provider that FAILS on the forced call does not crash the agent (rc 0, an answer): the persona is BLOCKING (did not finish within its budget) with the three steps it ran kept"
check python3 - "$work/capfail/out.json" "$work/capfail/err.txt" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert any(f["kind"] == "blocking" and "did not finish within its budget" in f["text"] for f in a["findings"]), a
assert a["tokens"] == 1200 and a["transcript"].count("$ echo step") == 3, a
PY
CASE="the forced finish call that fails is the 4th call of the SAME provider process, which is then gone"
check test "$(calls capfail)" -eq 4 -a "$(starts capfail)" -eq 1
check nothing_left capfail
CASE="no forced call when the model finishes by itself under the reserve: a finish at call 2 ends the run with 2 calls"
BUDGET=1000 agent capearly '[{"usage":{"tokens":100},"action":{"type":"shell","command":"echo step"}},{"usage":{"tokens":100},"action":{"type":"finish","findings":[]}}]'
check test "$(calls capearly)" -eq 2
agent steplimit '[{"usage":{"tokens":0},"action":{"type":"shell","command":"echo again"}}]' --max-steps 5
CASE="a model that spends no tokens and never finishes is still stopped, by the step limit (5 calls)"
check test "$rc" -eq 0 -a "$(calls steplimit)" -eq 5
check grep -qi 'step limit' "$work/steplimit/out.json"
CASE="a persona stopped by the step limit did NOT finish: that is a blocking finding (did not finish), never a quiet pass"
check python3 - "$work/steplimit/out.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert any(f["kind"] == "blocking" and "did not finish" in f["text"].lower() for f in a["findings"]), a
PY
agent noaction '[{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
CASE="a persona that finishes without running a single shell action exercised nothing: blocking, never a pass"
check python3 - "$work/noaction/out.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert any(f["kind"] == "blocking" and "without running" in f["text"].lower() for f in a["findings"]), a
PY
agent actions '[{"usage":{"tokens":1},"action":{"type":"shell","command":"exit 3"}},{"usage":{"tokens":1},"action":{"type":"shell","command":"echo ok"}},{"usage":{"tokens":1},"action":{"type":"shell","tool":"nosuchtool","args":["x"]}},{"usage":{"tokens":1},"action":{"type":"shell","tool":"cosign","args":["version"]}},{"usage":{"tokens":1},"action":{"type":"finish","findings":[]}}]'
CASE="the answer's actions record WHAT was executed, in order: the TOOL, the argv and the exit status (shell: sh -c <command>; a tool: its args); a refused action is not among them; commands stay the display labels"
check python3 - "$work/actions/out.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert a["commands"] == ["exit 3", "echo ok", "cosign version"], a
assert a["actions"] == [{"tool": "shell", "argv": ["sh", "-c", "exit 3"], "exit": 3}, {"tool": "shell", "argv": ["sh", "-c", "echo ok"], "exit": 0}, {"tool": "cosign", "argv": ["version"], "exit": 0}], a
assert "exits" not in a, a
PY
# --- the compliance reviewer's PROOF identifies the operation actually executed (advisor 0250, step 8 round 2): a recorded action whose TOOL is cosign, whose first
# argument (the subcommand) is `verify` (the only cosign verification docs/verify-release.md documents for an image; `verify-blob` checks a file, `gh attestation verify`
# is not a cosign command), that names the RC image by its DIGEST as an argument, and exited 0. Words in echo, a comment, a quoted string or a shell action are no proof.
RC="ghcr.io/example/cache@sha256:$(printf 'c%.0s' $(seq 64))"
OTHER="ghcr.io/example/cache@sha256:$(printf 'd%.0s' $(seq 64))"
cat >"$work/proof.py" <<'PY'
import importlib.util, json, os, sys
sp = importlib.util.spec_from_file_location("driver", sys.argv[1]); m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m)
a = json.load(open(sys.argv[2]))
print("PROOF" if m.verified_digest(a, sys.argv[3], key_ok=len(sys.argv) > 4) else "NOPROOF")
PY
driver_py="$root/bin/persona-uat.py"
# key_ok is true (the reviewer'"'"'s release.rsa.pub equals build/keys/release.rsa.pub: bin/persona-uat-test.sh cmpk22-24) only for
# the three release-key proof cases; every other case is judged with key_ok false
verdict() {
  local k=(); case "$1" in px-key-release|px-key-release-eq|px-key-release-after) k=(key_ok) ;; esac
  python3 "$work/proof.py" "$driver_py" "$work/$1/out.json" "$RC" ${k[@]+"${k[@]}"}
}
ISS="https://token.actions.githubusercontent.com"
IDRE="^https://github.com/example/cache/.github/workflows/stage-promote.yml@refs/tags/v1.0.0$"
IDF='"--certificate-identity-regexp='"$IDRE"'","--certificate-oidc-issuer='"$ISS"'"'
PROOFCASES=(
 'px-echo|{"type":"shell","command":"echo verify '"$RC"'"}|NOPROOF'
 'px-comment|{"type":"shell","command":"true # sbom '"$RC"'"}|NOPROOF'
 'px-shellcosign|{"type":"shell","command":"cosign verify '"$RC"'"}|NOPROOF'
 'px-quoted|{"type":"shell","command":"sh -c \"cosign verify '"$RC"'\""}|NOPROOF'
 'px-shelltoolcosign|{"type":"shell","tool":"shell","command":"cosign verify-attestation '"$RC"'"}|NOPROOF'
 'px-version|{"type":"shell","tool":"cosign","args":["version","'"$RC"'"]}|NOPROOF'
 'px-otherdigest|{"type":"shell","tool":"cosign","args":["verify","'"$OTHER"'"]}|NOPROOF'
 'px-flagvalue|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity=x@sha256:'"$(printf 'c%.0s' $(seq 64))"'","ghcr.io/example/cache:1.0"]}|NOPROOF'
 'px-verifyblob|{"type":"shell","tool":"cosign","args":["verify-blob","'"$RC"'"]}|NOPROOF'
 'px-tagonly|{"type":"shell","tool":"cosign","args":["verify","ghcr.io/example/cache:1.0"]}|NOPROOF'
 'px-kubectlverify|{"type":"shell","tool":"kubectl","args":["verify","'"$RC"'"]}|NOPROOF'
 'px-help|{"type":"shell","tool":"cosign","args":["verify","--help","'"$RC"'"]}|NOPROOF'
 'px-h|{"type":"shell","tool":"cosign","args":["verify","-h","'"$RC"'"]}|NOPROOF'
 'px-version2|{"type":"shell","tool":"cosign","args":["verify","--version","'"$RC"'"]}|NOPROOF'
 'px-helpafter|{"type":"shell","tool":"cosign","args":["verify","'"$RC"'","--help"]}|NOPROOF'
 'px-helpfirst|{"type":"shell","tool":"cosign","args":["--help","verify","'"$RC"'"]}|NOPROOF'
 'px-flagvalue-sep|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity","'"$RC"'","ghcr.io/example/cache:1.0"]}|NOPROOF'
 'px-flagvalue-other|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity=x","'"$OTHER"'"]}|NOPROOF'
 'px-twopositionals|{"type":"shell","tool":"cosign","args":["verify","'"$OTHER"'","'"$RC"'"]}|NOPROOF'
 'px-unknownflag|{"type":"shell","tool":"cosign","args":["verify","--mystery","'"$RC"'"]}|NOPROOF'
 'px-att-notype|{"type":"shell","tool":"cosign","args":["verify-attestation","'"$RC"'"]}|NOPROOF'
 'px-att-help|{"type":"shell","tool":"cosign","args":["verify-attestation","--type","slsaprovenance","-h","'"$RC"'"]}|NOPROOF'
 'px-good|{"type":"shell","tool":"cosign","args":["verify",'"$IDF"',"'"$RC"'"]}|PROOF'
 'px-good-exact|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity=https://github.com/example/cache/.github/workflows/stage-promote.yml@refs/tags/v1.0.0","--certificate-oidc-issuer='"$ISS"'","'"$RC"'"]}|PROOF'
 'px-good-sep|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity-regexp","^https://github\\.com/example/cache/\\.github/workflows/stage-promote\\.yml@refs/tags/v1\\.0\\.0$","--certificate-oidc-issuer","'"$ISS"'","'"$RC"'"]}|PROOF'
 'px-good-output|{"type":"shell","tool":"cosign","args":["verify",'"$IDF"',"-o","json","'"$RC"'"]}|PROOF'
 'px-otherrepo-samedigest|{"type":"shell","tool":"cosign","args":["verify",'"$IDF"',"registry.example/other/repo@sha256:'"$(printf 'c%.0s' $(seq 64))"'"]}|NOPROOF'
 'px-evilrepo-samedigest|{"type":"shell","tool":"cosign","args":["verify",'"$IDF"',"ghcr.io/evil/cache@sha256:'"$(printf 'c%.0s' $(seq 64))"'"]}|NOPROOF'
 'px-key|{"type":"shell","tool":"cosign","args":["verify","--key","cosign.pub",'"$IDF"',"'"$RC"'"]}|NOPROOF'
 'px-key-only|{"type":"shell","tool":"cosign","args":["verify","--key=cosign.pub","'"$RC"'"]}|NOPROOF'
 'px-att-only|{"type":"shell","tool":"cosign","args":["verify-attestation","--type","slsaprovenance",'"$IDF"',"'"$RC"'"]}|NOPROOF'
 'px-att-good-flags|{"type":"shell","tool":"cosign","args":["verify-attestation",'"$IDF"',"'"$RC"'"]}|NOPROOF'
 'px-att-typeeq|{"type":"shell","tool":"cosign","args":["verify-attestation","--type=spdxjson","'"$RC"'"]}|NOPROOF'
 'px-noid|{"type":"shell","tool":"cosign","args":["verify","--certificate-oidc-issuer='"$ISS"'","'"$RC"'"]}|NOPROOF'
 'px-noissuer|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity-regexp='"$IDRE"'","'"$RC"'"]}|NOPROOF'
 'px-wrongid-workflow|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity-regexp=^https://github.com/example/cache/.github/workflows/release.yml@refs/tags/v1.0.0$","--certificate-oidc-issuer='"$ISS"'","'"$RC"'"]}|NOPROOF'
 'px-wrongid-repo|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity-regexp=^https://github.com/evil/cache/.github/workflows/stage-promote.yml@refs/tags/v1.0.0$","--certificate-oidc-issuer='"$ISS"'","'"$RC"'"]}|NOPROOF'
 'px-id-alternation|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity-regexp=^https://github.com/example/cache/.github/workflows/stage-promote.yml@refs/tags/v1.0.0$|.*","--certificate-oidc-issuer='"$ISS"'","'"$RC"'"]}|NOPROOF'
 'px-id-tag-wild|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity-regexp=^https://github.com/example/cache/.github/workflows/stage-promote.yml@refs/tags/v.*","--certificate-oidc-issuer='"$ISS"'","'"$RC"'"]}|NOPROOF'
 'px-id-tag-plus|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity-regexp=^https://github.com/example/cache/.github/workflows/stage-promote.yml@refs/tags/v1.0.0.+","--certificate-oidc-issuer='"$ISS"'","'"$RC"'"]}|NOPROOF'
 'px-id-tag-class|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity-regexp=^https://github.com/example/cache/.github/workflows/stage-promote.yml@refs/tags/v1.0.[0-9]","--certificate-oidc-issuer='"$ISS"'","'"$RC"'"]}|NOPROOF'
 'px-id-tag-empty|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity-regexp=^https://github.com/example/cache/.github/workflows/stage-promote.yml@refs/tags/v$","--certificate-oidc-issuer='"$ISS"'","'"$RC"'"]}|NOPROOF'
 'px-id-tag-group|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity-regexp=^https://github.com/example/cache/.github/workflows/stage-promote.yml@refs/tags/v1.0.0(x)?$","--certificate-oidc-issuer='"$ISS"'","'"$RC"'"]}|NOPROOF'
 'px-id-wild|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity-regexp=.*","--certificate-oidc-issuer='"$ISS"'","'"$RC"'"]}|NOPROOF'
 'px-id-two-one-bad|{"type":"shell","tool":"cosign","args":["verify",'"$IDF"',"--certificate-identity=https://github.com/evil/x/.github/workflows/y.yml@refs/heads/main","'"$RC"'"]}|NOPROOF'
 'px-badissuer|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity-regexp='"$IDRE"'","--certificate-oidc-issuer=https://evil.example","'"$RC"'"]}|NOPROOF'
 'px-issuer-regexp|{"type":"shell","tool":"cosign","args":["verify","--certificate-identity-regexp='"$IDRE"'","--certificate-oidc-issuer-regexp=.*","'"$RC"'"]}|NOPROOF'
 'px-offline|{"type":"shell","tool":"cosign","args":["verify","--offline",'"$IDF"',"'"$RC"'"]}|NOPROOF'
 'px-insecure-tlog|{"type":"shell","tool":"cosign","args":["verify","--insecure-ignore-tlog",'"$IDF"',"'"$RC"'"]}|NOPROOF'
 'px-given-cert|{"type":"shell","tool":"cosign","args":["verify","--certificate","cert.pem",'"$IDF"',"'"$RC"'"]}|NOPROOF'
 'px-good-but-unknownflag|{"type":"shell","tool":"cosign","args":["verify","--mystery",'"$IDF"',"'"$RC"'"]}|NOPROOF'
 'px-good-plus-help|{"type":"shell","tool":"cosign","args":["verify",'"$IDF"',"--help=true","'"$RC"'"]}|NOPROOF'
 'px-help-true|{"type":"shell","tool":"cosign","args":["verify","--help=true","'"$RC"'"]}|NOPROOF'
 'px-help-false|{"type":"shell","tool":"cosign","args":["verify","--help=false","'"$RC"'"]}|NOPROOF'
 'px-help-after-true|{"type":"shell","tool":"cosign","args":["verify","'"$RC"'","--help=true"]}|NOPROOF'
 'px-onedash-help|{"type":"shell","tool":"cosign","args":["verify","-help","'"$RC"'"]}|NOPROOF'
 'px-abbrev-hel|{"type":"shell","tool":"cosign","args":["verify","--hel","'"$RC"'"]}|NOPROOF'
 'px-abbrev-he|{"type":"shell","tool":"cosign","args":["verify","--he","'"$RC"'"]}|NOPROOF'
 'px-abbrev-h|{"type":"shell","tool":"cosign","args":["verify","--h","'"$RC"'"]}|NOPROOF'
 'px-help-upper|{"type":"shell","tool":"cosign","args":["verify","--HELP=1","'"$RC"'"]}|NOPROOF'
 'px-version-true|{"type":"shell","tool":"cosign","args":["verify","--version=true","'"$RC"'"]}|NOPROOF'
 'px-onedash-version|{"type":"shell","tool":"cosign","args":["verify","-version","'"$RC"'"]}|NOPROOF'
 'px-abbrev-ver|{"type":"shell","tool":"cosign","args":["verify","--ver","'"$RC"'"]}|NOPROOF'
 'px-cluster-h|{"type":"shell","tool":"cosign","args":["verify","-dh","'"$RC"'"]}|NOPROOF'
 'px-att-help-true|{"type":"shell","tool":"cosign","args":["verify-attestation","--type","slsaprovenance","--help=true","'"$RC"'"]}|NOPROOF'
 'px-key-release|{"type":"shell","tool":"cosign","args":["verify","--key","release.rsa.pub","'"$RC"'"]}|PROOF'
 'px-key-release-eq|{"type":"shell","tool":"cosign","args":["verify","--key=release.rsa.pub","'"$RC"'"]}|PROOF'
 'px-key-release-after|{"type":"shell","tool":"cosign","args":["verify","'"$RC"'","--key","release.rsa.pub"]}|PROOF'
 'px-key-other-file|{"type":"shell","tool":"cosign","args":["verify","--key","cosign.pub","'"$RC"'"]}|NOPROOF'
 'px-key-release-dotslash|{"type":"shell","tool":"cosign","args":["verify","--key","./release.rsa.pub","'"$RC"'"]}|NOPROOF'
 'px-key-release-abs|{"type":"shell","tool":"cosign","args":["verify","--key","/tmp/release.rsa.pub","'"$RC"'"]}|NOPROOF'
 'px-key-release-suffix|{"type":"shell","tool":"cosign","args":["verify","--key","release.rsa.pub.evil","'"$RC"'"]}|NOPROOF'
 'px-key-release-kms|{"type":"shell","tool":"cosign","args":["verify","--key","awskms:///alias/fosterstack-release-signing","'"$RC"'"]}|NOPROOF'
 'px-key-release-insecure|{"type":"shell","tool":"cosign","args":["verify","--key","release.rsa.pub","--insecure-ignore-tlog","'"$RC"'"]}|NOPROOF'
 'px-key-release-offline|{"type":"shell","tool":"cosign","args":["verify","--key","release.rsa.pub","--offline","'"$RC"'"]}|NOPROOF'
 'px-key-release-identity|{"type":"shell","tool":"cosign","args":["verify","--key","release.rsa.pub",'"$IDF"',"'"$RC"'"]}|NOPROOF'
 'px-key-release-twice|{"type":"shell","tool":"cosign","args":["verify","--key","release.rsa.pub","--key","other.pub","'"$RC"'"]}|NOPROOF'
 'px-key-release-otherdigest|{"type":"shell","tool":"cosign","args":["verify","--key","release.rsa.pub","'"$OTHER"'"]}|NOPROOF'
)
for pc in "${PROOFCASES[@]}"; do
  name=${pc%%|*}; rest=${pc#*|}; act=${rest%|*}; want=${rest##*|}
  agent "$name" "[{\"usage\":{\"tokens\":1},\"action\":$act},{\"usage\":{\"tokens\":1},\"action\":{\"type\":\"finish\",\"findings\":[]}}]"
  CASE="compliance proof via the REAL agent loop ($name): the driver's predicate reads $want (the tool field, the subcommand and the digest argument decide, never keywords in text)"
  check test "$(verdict "$name")" = "$want"
done
CASE="compliance proof: a verification action that FAILED (cosign exit 1) is no proof, whatever it names"
python3 - "$work" <<'PY'
import json, sys
a = {"commands": ["cosign verify x"], "actions": [{"tool": "cosign", "argv": ["verify", "ghcr.io/example/cache@sha256:" + "c" * 64], "exit": 1}], "findings": [], "tokens": 1, "transcript": ""}
json.dump(a, open(sys.argv[1] + "/failedproof.json", "w"))
PY
check test "$(python3 "$work/proof.py" "$driver_py" "$work/failedproof.json" "$RC")" = "NOPROOF"
# --- the transcript is STREAMED to a file after every action (step 8 round 1, Codex B5): a timeout kill keeps the completed actions ------------------------
# --transcript-file PATH (the driver passes a private file OUTSIDE the sandbox, so no shell action can read or delete it): every executed action is appended,
# scrubbed, and flushed and fsynced before the next model call.
agent tfile '[{"usage":{"tokens":10},"action":{"type":"shell","command":"echo first-action-output"}},{"usage":{"tokens":10},"action":{"type":"shell","command":"echo second-action"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[{"kind":"friction","text":"f"}]}}]' --transcript-file "$work/tfile.log"
CASE="the transcript file holds every executed action and its output, scrubbed, and equals the answer's transcript when the run ends normally"
check python3 - "$work/tfile.log" "$work/tfile/out.json" <<'PY'
import json, sys
f = open(sys.argv[1]).read()
a = json.load(open(sys.argv[2]))
assert "$ echo first-action-output" in f and "first-action-output" in f.split("$ echo first-action-output", 1)[1] and "$ echo second-action" in f, f
assert f.strip() == a["transcript"].strip(), (f, a["transcript"])
PY
BUDGET=1000 MODEL=MODEL-TF-X agent tscrub '[{"usage":{"tokens":10},"action":{"type":"shell","command":"echo MODEL-TF-X ghp_abcdefghijkl"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]' --transcript-file "$work/tscrub.log"
CASE="the transcript file is scrubbed like the answer: neither the model name nor a credential-looking string is in it"
check none_match 'MODEL-TF-X|ghp_abcdefghijkl' "$work/tscrub.log"
# a REAL agent subprocess killed after one completed action (the second model call hangs): the file keeps the first action
mkdir -p "$work/tkill/sandbox"; echo README >"$work/tkill/sandbox/README.md"; echo '[{"usage":{"tokens":10},"action":{"type":"shell","command":"echo completed-before-kill"}},{"usage":{"tokens":10},"sleep":300,"action":{"type":"finish","findings":[]}}]' >"$work/tkill/plan.json"
: >"$work/tkill/fp.log"; : >"$work/tkill/fd.log"; sed "s#__LOG__#$work/tkill/fd.log#" "$work/docker.tmpl" >"$work/tkill/docker"; chmod +x "$work/tkill/docker"; rm -f "$work/tkill/t.log"
printf '{"persona":"readme-evaluator","instructions":"x","docs_dir":"%s","endpoint":"http://127.0.0.1:18080","image":"x@sha256:%s","model":"M-K","token_budget":400000,"tools":{}}' "$work/tkill/sandbox" "$(printf 'a%.0s' $(seq 64))" >"$work/tkill/req.json"
python3 - "$agent" "$work" <<'PY'
import os, signal, subprocess, sys, time
agent, w = sys.argv[1:3]
d = w + "/tkill"
p = subprocess.Popen(["python3", agent, "--docker", d + "/docker", "--tools", w + "/tools.json", "--provider-cmd", "python3 %s/fp.py %s" % (w, d), "--label", "persona-uat=11111111-2222-3333-4444-555555555555", "--network", "container:persona-uat-0a1b2c3d-holder",
                      "--transcript-file", d + "/t.log"], stdin=open(d + "/req.json"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
end = time.time() + 30
while time.time() < end and not (os.path.exists(d + "/t.log") and "completed-before-kill" in open(d + "/t.log").read()):
    time.sleep(0.2)
try:
    os.killpg(p.pid, signal.SIGKILL)
except (ProcessLookupError, PermissionError):
    pass
p.wait()
PY
CASE="a REAL agent process killed (SIGKILL) while its second model call hangs keeps the completed action in the transcript file (written and flushed before the next call)"
check grep -q 'completed-before-kill' "$work/tkill/t.log"
agent tcap '[{"usage":{"tokens":1},"action":{"type":"shell","command":"echo first-line-kept"}},{"usage":{"tokens":1},"action":{"type":"shell","command":"seq 1 400"}},{"usage":{"tokens":1},"action":{"type":"finish","findings":[]}}]' --transcript-file "$work/tcap.log" --transcript-max-bytes 600
CASE="the streamed transcript file is capped (--transcript-max-bytes, 16 MiB by default): the first actions are kept, one explicit marker says the rest was not written, the file never grows past the cap, and the ANSWER's transcript is complete"
check python3 - "$work/tcap.log" "$work/tcap/out.json" <<'PY'
import json, sys
f = open(sys.argv[1]).read()
a = json.load(open(sys.argv[2]))
assert "echo first-line-kept" in f and "first-line-kept" in f.split("echo first-line-kept", 1)[1], f
assert f.count("[... the transcript file reached its cap") == 1, f[-200:]
assert len(f.encode()) <= 600 + 200, len(f.encode())
assert "400" in a["transcript"], "the answer's own transcript must stay complete"
PY
CASE="an unwritable --transcript-file fails the agent closed (non-zero, nothing on stdout): a transcript that cannot be kept is not a run"
agent tbad '[{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]' --transcript-file /nonexistent-dir/t.log
check test "$rc" -ne 0 -a ! -s "$work/tbad/out.json"

# --- the JOURNAL (debate round, B2): a structured record BEFORE each command runs, a result record after -----------------------------------------
# --journal-file PATH (private, outside the sandbox, like the transcript file): one JSON object per line. {"t":"action","id","command","started_at"} is written, flushed and fsynced BEFORE the command
# is launched; {"t":"result","id","exit","bytes","truncated"} after. A command killed or timed out before it returned is recoverable from its action record alone.
agent jrn '[{"usage":{"tokens":10},"action":{"type":"shell","command":"echo first-j\necho second-line-j"}},{"usage":{"tokens":10},"action":{"type":"shell","command":"seq 1 5000"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]' --journal-file "$work/jrn.log"
CASE="the journal holds an action record then a result record per executed command: the id joins them, a multi-line command is one JSON string, the result has the exit status, byte counts and truncation flags (a 5000-line output is clipped for the model: truncated true)"
check python3 - "$work/jrn.log" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1])]
kinds = [(r["t"], r["id"]) for r in recs]
assert kinds == [("action", 1), ("result", 1), ("action", 2), ("result", 2)], kinds
assert recs[0]["command"] == "echo first-j\necho second-line-j" and recs[0]["started_at"], recs[0]
assert recs[1]["exit"] == 0 and set(recs[1]["bytes"]) == {"stdout", "stderr"} and recs[1]["truncated"] == {"stdout": False, "stderr": False}, recs[1]
assert recs[3]["truncated"]["stdout"] is True and recs[3]["bytes"]["stdout"] > 8000, recs[3]
assert not any(r.get("command_truncated") for r in recs)
PY
BUDGET=1000 MODEL=MODEL-JR-X agent jscrub '[{"usage":{"tokens":10},"action":{"type":"shell","command":"echo MODEL-JR-X ghp_abcdefghijkl"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]' --journal-file "$work/jscrub.log"
CASE="the journal is scrubbed like the transcript: neither the model name nor a credential-looking string is in it"
check none_match 'MODEL-JR-X|ghp_abcdefghijkl' "$work/jscrub.log"
# a REAL agent whose command's docker client kills the agent at execution entry (SIGKILL): the action record is already in the journal and there is no result record
mkdir -p "$work/jkill/sandbox"; echo README >"$work/jkill/sandbox/README.md"
cat >"$work/jkill/plan.json" <<'JSON'
[{"usage":{"tokens":10},"action":{"type":"shell","command":"curl http://killed-before-return.example/\necho more"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]
JSON
: >"$work/jkill/fp.log"; printf '#!/bin/sh\nkill -9 $PPID\nsleep 5\n' >"$work/jkill/docker"; chmod +x "$work/jkill/docker"; rm -f "$work/jkill/j.log"
printf '{"persona":"readme-evaluator","instructions":"x","docs_dir":"%s","endpoint":"http://127.0.0.1:18080","image":"x@sha256:%s","model":"M-K","token_budget":400000,"tools":{}}' "$work/jkill/sandbox" "$(printf 'a%.0s' $(seq 64))" >"$work/jkill/req.json"
python3 - "$agent" "$work" <<'PY'
import subprocess, sys
agent, w = sys.argv[1:3]
d = w + "/jkill"
p = subprocess.Popen(["python3", agent, "--docker", d + "/docker", "--tools", w + "/tools.json", "--provider-cmd", "python3 %s/fp.py %s" % (w, d), "--label", "persona-uat=11111111-2222-3333-4444-555555555555", "--network", "container:persona-uat-0a1b2c3d-holder",
                      "--journal-file", d + "/j.log", "--transcript-file", d + "/t.log"], stdin=open(d + "/req.json"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
p.wait(timeout=60)
PY
CASE="an interruption at execution entry (the process is killed as the command is launched) leaves the command in the journal as an action record with no result record, and the multi-line command whole"
check python3 - "$work/jkill/j.log" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1])]
assert [(r["t"], r["id"]) for r in recs] == [("action", 1)], recs
assert recs[0]["command"] == "curl http://killed-before-return.example/\necho more", recs
PY
agent jline '[{"usage":{"tokens":1},"action":{"type":"shell","command":"echo 0123456789012345678901234567890123456789012345678901234567890123456789"}},{"usage":{"tokens":1},"action":{"type":"finish","findings":[]}}]' --journal-file "$work/jline.log" --journal-line-max 40
CASE="a command longer than the journal's line cap is stored cut to the cap with command_truncated true and its original length, never silently shortened"
check python3 - "$work/jline.log" <<'PY'
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1])]
a = recs[0]
assert a["t"] == "action" and len(a["command"]) <= 40 and a["command_truncated"] is True and a["command_length"] == len("echo 0123456789012345678901234567890123456789012345678901234567890123456789"), a
PY
agent jcap '[{"usage":{"tokens":1},"action":{"type":"shell","command":"echo first-kept"}},{"usage":{"tokens":1},"action":{"type":"shell","command":"echo second-kept-maybe"}},{"usage":{"tokens":1},"action":{"type":"shell","command":"echo third-not-written"}},{"usage":{"tokens":1},"action":{"type":"finish","findings":[]}}]' --journal-file "$work/jcap.log" --journal-max-bytes 400
CASE="the journal is capped (--journal-max-bytes): exactly one journal_cap record says later records are not written, the file never grows past the cap plus that one record, and the answer's own command list stays complete"
check python3 - "$work/jcap.log" "$work/jcap/out.json" <<'PY'
import json, os, sys
raw = open(sys.argv[1]).read()
recs = [json.loads(l) for l in raw.splitlines()]
caps = [r for r in recs if r["t"] == "journal_cap"]
assert len(caps) == 1 and recs[-1]["t"] == "journal_cap", recs
assert "third-not-written" not in raw and "first-kept" in raw, raw
assert len(raw.encode()) <= 400 + 200, len(raw.encode())
a = json.load(open(sys.argv[2]))
assert a["commands"] == ["echo first-kept", "echo second-kept-maybe", "echo third-not-written"], a["commands"]
PY
agent jbad '[{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]' --journal-file /nonexistent-dir/j.log
CASE="an unwritable --journal-file fails the agent closed (non-zero, nothing on stdout): commands that cannot be recorded are not run"
check test "$rc" -ne 0 -a ! -s "$work/jbad/out.json"

# --- the loop works: actions run, their output goes back, a finish ends it ----------------------------------------
agent finish '[{"usage":{"tokens":300},"action":{"type":"shell","command":"echo $((6*7)) > made.txt; cat made.txt"}},
               {"usage":{"tokens":250},"action":{"type":"finish","findings":[{"kind":"friction","text":"first step unclear"},{"kind":"blocking","text":"step 2 fails as written"}]}}]'
CASE="the shell action ran (its file exists in the sandbox), its output went back to the model, and the finish ended the run"
check test "$rc" -eq 0 -a "$(calls finish)" -eq 2 -a -s "$work/finish/sandbox/made.txt"
check python3 - "$work/finish/fp.log" "$work/finish/out.json" <<'PY'
import json, sys
calls = [json.loads(l) for l in open(sys.argv[1])]
first_cmd = json.dumps(calls[0]["req"]["messages"])
import re
# the computed output is the number 42 ON ITS OWN: a random port or id in a request can hold the digits 42 inside a longer number, which is not the output
standalone_42 = lambda text: re.search(r"(?<![0-9])42(?![0-9])", text) is not None
assert not standalone_42(first_cmd) and standalone_42(json.dumps(calls[1]["req"]["messages"])), "the action's COMPUTED output never reached the model"
a = json.load(open(sys.argv[2]))
assert a["findings"] == [{"kind": "friction", "text": "first step unclear"}, {"kind": "blocking", "text": "step 2 fails as written"}], a
assert a["tokens"] == 550, a
assert a["commands"] == ["echo $((6*7)) > made.txt; cat made.txt"] and a["actions"] == [{"tool": "shell", "argv": ["sh", "-c", "echo $((6*7)) > made.txt; cat made.txt"], "exit": 0}], ("every executed action has its tool, argv and exit status, in order", a)
assert standalone_42(a["transcript"]) and "step 2 fails" in a["transcript"], a
PY
CASE="the first model call carries the restriction: only the public documentation, do not clone the repository, do not read its source"
check python3 - "$work/finish/fp.log" <<'PY'
import json, sys
r = json.loads(open(sys.argv[1]).readline())["req"]
s = (r["system"] + json.dumps(r["messages"])).lower()
assert "only the public documentation" in s and "do not clone" in s and "source" in s, s
PY
CASE="the first model call carries the persona's instructions and the endpoint"
check python3 - "$work/finish/fp.log" <<'PY'
import json, sys
r = json.loads(open(sys.argv[1]).readline())["req"]
s = r["system"] + json.dumps(r["messages"])
assert "evaluator with only the README" in s and "http://127.0.0.1:18080" in s, s
PY

# --- a FAILING documented step: its exit status and stderr (not merged into stdout) reach the model, and the model's finding is driven by them
agent failcmd '[{"usage":{"tokens":10},"action":{"type":"shell","command":"echo before; echo oops-on-stderr >&2; exit 3"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[{"kind":"blocking","text":"step failed"}]}}]'
CASE="a command that fails: the model receives its exit status (3), its stdout AND its stderr, labelled, in the next request"
check python3 - "$work/failcmd/fp.log" <<'PY'
import json, sys
calls = [json.loads(l) for l in open(sys.argv[1])]
m = json.dumps(calls[1]["req"]["messages"])
assert "exit status: 3" in m and "before" in m and "oops-on-stderr" in m, m
assert "stderr" in m.lower(), "stderr is not labelled as such"
PY
CASE="and the transcript keeps the failing command's status and stderr too"
check grep -q 'exit status: 3' "$work/failcmd/out.json"
check grep -q 'oops-on-stderr' "$work/failcmd/out.json"

# --- delta 4 (advisor 0207): whether the endpoint was contacted is NO LONGER decided here. The driver proves it with the endpoint's request
# counter before and after the persona's window. The three former cases (an irrelevant action then a clean finish was blocking; naming an
# unreachable endpoint was blocking; reaching it was needed for a clean pass) are CHANGED: the agent adds no finding about the endpoint at all.
agent irrelevant '[{"usage":{"tokens":10},"action":{"type":"shell","command":"true"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
CASE="an irrelevant action followed by an empty finish: the agent adds NO endpoint finding (contact is proved by the driver's request counter, not guessed here)"
check python3 - "$work/irrelevant/out.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert a["findings"] == [], a
PY
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$work" >/dev/null 2>&1 & SRV=$!
trap 'kill $SRV 2>/dev/null; rm -rf "$work"' EXIT
for _ in 1 2 3 4 5 6 7 8 9 10; do python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:18080')" 2>/dev/null && break; sleep 0.3; done
echo "ok-endpoint" >"$work/healthz"
ENDPOINT=http://127.0.0.1:18099 agent neverreached '[{"usage":{"tokens":10},"action":{"type":"shell","command":"python3 -c \"import sys,urllib.request as u; print(u.urlopen(sys.argv[1]).read().decode())\" http://127.0.0.1:18099/healthz || true"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
CASE="a command naming an endpoint where nothing listens (output empty) no longer earns a finding from the agent either: findings stay empty and none mentions the endpoint (an implementation that kept the old 'reached' rule fails this)"
check python3 - "$work/neverreached/out.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert a["findings"] == [] and "endpoint" not in json.dumps(a["findings"]).lower(), a
PY
agent contacted '[{"usage":{"tokens":10},"action":{"type":"shell","command":"python3 -c \"import sys,urllib.request as u; print(u.urlopen(sys.argv[1]).read().decode())\" http://127.0.0.1:18080/healthz"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
CASE="a persona whose command reached the endpoint (exit 0, a non-empty answer) may finish clean (findings stay empty)"
check python3 - "$work/contacted/out.json" <<'PY'
import json, sys
assert json.load(open(sys.argv[1]))["findings"] == []
PY
CASE="a persona that reports its own findings keeps them, endpoint contact or not"
check python3 - "$work/finish/out.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert a["findings"] == [{"kind": "friction", "text": "first step unclear"}, {"kind": "blocking", "text": "step 2 fails as written"}], a
PY

# --- AC5 (and AC4): the shell is a pinned, unprivileged container that can see ONLY the sandbox -------------------
CASE="every shell action's docker call is EXACTLY: run --rm --network container:<the persona's holder> --label persona-uat=<uuid> -v <sandbox>:/work -w /work <pinned shell image> sh -c <command>"
check python3 - "$work/finish/fd.log" "$work/finish/sandbox" "$SHL" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
assert rows, "no shell action went through docker"
for r in rows:
    a = r["argv"]
    # a full-argv ALLOWLIST: nothing can be added (no --privileged, --mount, --volume, --env=, -eX=Y, --user, --device ...)
    assert a[:12] == ["run", "--rm", "--network", "container:persona-uat-0a1b2c3d-holder", "--label", "persona-uat=11111111-2222-3333-4444-555555555555", "-v", sys.argv[2] + ":/work", "-w", "/work", sys.argv[3], "sh"], a
    assert a[12] == "-c" and len(a) == 14, a
PY
CASE="the endpoint is reachable from the shell by name: every action joins the persona's holder container's network (--network container:<holder>), never the host's"
check python3 - "$work/finish/fd.log" <<'PY'
import json, sys
rows = [json.loads(l)["argv"] for l in open(sys.argv[1])]
assert rows and all(a[a.index("--network") + 1] == "container:persona-uat-0a1b2c3d-holder" for a in rows), rows
PY
# the network is a refused vector unless it is the persona's own holder: the agent exits non-zero and runs nothing
for nv in host bridge none "container:other" "container:persona-uat-0a1b2c3d-holder;x" "container:persona-uat-0a1b2c3d" "container:persona-uat-0a1b2c3d-holder --privileged" "HOST" "x"; do
  NET="$nv" agent "nethost" '[{"usage":{"tokens":10},"action":{"type":"shell","command":"echo ran > ran.txt"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
  CASE="--network '$nv' is refused: the agent exits non-zero with nothing on stdout and runs no container"
  check test "$rc" -ne 0 -a ! -s "$work/nethost/out.json" -a ! -s "$work/nethost/fd.log" -a ! -e "$work/nethost/sandbox/ran.txt"
done
rm -rf "$work/nonet"; mkdir -p "$work/nonet/sandbox"; echo README >"$work/nonet/sandbox/README.md"; : >"$work/nonet/fp.log"; : >"$work/nonet/fd.log"; echo '[]' >"$work/nonet/plan.json"; sed "s#__LOG__#$work/nonet/fd.log#" "$work/docker.tmpl" >"$work/nonet/docker"; chmod +x "$work/nonet/docker"
printf '{"persona":"readme-evaluator","instructions":"x","docs_dir":"%s","endpoint":"http://endpoint:8080","image":"x@sha256:%s","model":"M","token_budget":1000,"tools":{}}' "$work/nonet/sandbox" "$(printf 'a%.0s' $(seq 64))" >"$work/nonet/req.json"
rc=0; python3 "$agent" --docker "$work/nonet/docker" --tools "$work/tools.json" --provider-cmd "python3 $work/fp.py $work/nonet" --label "$LABEL" <"$work/nonet/req.json" >"$work/nonet/out.json" 2>/dev/null || rc=$?
CASE="a missing --network is refused too (there is no default network): non-zero, nothing on stdout, no container"
check test "$rc" -ne 0 -a ! -s "$work/nonet/out.json" -a ! -s "$work/nonet/fd.log"
CASE="the docker call's environment is an allowlist: PATH, HOME and the docker client's own settings, no model or GitHub credential"
check python3 - "$work/finish/fd.log" <<'PY'
import json, sys
ok = {"PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TMPDIR", "PWD", "SHLVL", "_", "__CF_USER_TEXT_ENCODING",
      "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT"}
for l in open(sys.argv[1]):
    env = json.loads(l)["env"]
    extra = [k for k in env if k not in ok]
    assert not extra, extra
PY
CASE="the provider (and only the provider) is given the model credential"
check python3 - "$work/finish/fp.log" <<'PY'
import json, sys
assert all(json.loads(l)["key"] == "SECRET-MODEL-KEY" for l in open(sys.argv[1]))
PY
CASE="fence 1: docker flags typed by the model stay INSIDE the command argument: the docker argv is the same fixed shape (12 tokens), never a new option"
agent flags '[{"usage":{"tokens":10},"action":{"type":"shell","command":"--privileged -v /:/host --network host --pid=host -e AWS_SECRET_ACCESS_KEY=x /var/run/docker.sock"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
check python3 - "$work/flags/fd.log" "$work/flags/sandbox" "$SHL" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
assert len(rows) == 1
a = rows[0]["argv"]
assert a[:12] == ["run", "--rm", "--network", "container:persona-uat-0a1b2c3d-holder", "--label", "persona-uat=11111111-2222-3333-4444-555555555555", "-v", sys.argv[2] + ":/work", "-w", "/work", sys.argv[3], "sh"] and a[12] == "-c" and len(a) == 14, a
assert a.count("-v") == 1 and "--privileged" not in a[:12] and "--pid=host" not in a[:12]
PY
CASE="fence 1: the provider's environment holds the model identity and no job credential (no GitHub, AWS, ACTIONS_* or unknown variable)"
check python3 - "$work/finish/fp.log" <<'PY'
import json, re, sys
bad = re.compile(r"^(AWS_.*|ACTIONS_.*|GITHUB_.*|GH_.*|RUNNER_.*|SOME_UNKNOWN_SECRET)$")
rows = [json.loads(l) for l in open(sys.argv[1])]
assert rows
for r in rows:
    assert not [k for k in r["env"] if bad.match(k)], r["env"]
    assert "ANTHROPIC_API_KEY" in r["env"]
PY
CASE="fence 2: the agent never echoes its transcript or the shell output to its own stderr (the driver captures stderr, but nothing there is a transcript)"
check none_match 'step 2 fails|first step unclear|42' "$work/finish/err.txt"
agent timeout '[{"usage":{"tokens":10},"action":{"type":"shell","command":"sleep 5"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]' --shell-timeout 1
CASE="a shell action that runs too long is cut off, the model is told, and the persona carries on"
check test "$rc" -eq 0 -a "$(calls timeout)" -eq 2
check grep -qi 'timed out' "$work/timeout/out.json"
agent bigout '[{"usage":{"tokens":10},"action":{"type":"shell","command":"yes x | head -c 200000"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
CASE="a huge command output is truncated before it goes back to the model"
check python3 - "$work/bigout/fp.log" <<'PY'
import json, sys
calls = [json.loads(l) for l in open(sys.argv[1])]
assert len(json.dumps(calls[1]["req"]["messages"])) < 40000, len(json.dumps(calls[1]["req"]["messages"]))
PY

# a docker that fails for ITS OWN reasons (exit 125/126/127: the daemon, the image, the command could not be started) is not a command that failed
cat >"$work/docker-dead" <<'SH'
#!/bin/sh
echo "docker: Cannot connect to the Docker daemon" >&2
exit 125
SH
chmod +x "$work/docker-dead"
d="$work/dockerdead"; mkdir -p "$d/sandbox"; echo README >"$d/sandbox/README.md"; : >"$d/fp.log"
echo '[{"usage":{"tokens":10},"action":{"type":"shell","command":"ls"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]' >"$d/plan.json"
printf '{"persona":"readme-evaluator","instructions":"You are an evaluator.","docs_dir":"%s","endpoint":"http://127.0.0.1:18080","image":"x@sha256:%s","model":"M","token_budget":400000,"tools":{}}' "$d/sandbox" "$(printf 'a%.0s' $(seq 64))" >"$d/req.json"
rc=0; python3 "$agent" --docker "$work/docker-dead" --tools "$work/tools.json" --label "$LABEL" --provider-cmd "python3 $work/fp.py $d" <"$d/req.json" >"$d/out.json" 2>"$d/err.txt" || rc=$?
CASE="docker's own failure on a shell action (exit 125) fails the agent (the persona did not run); it is never returned to the model as a command error that lets the persona finish with nothing"
check test "$rc" -ne 0 -a ! -s "$d/out.json"
# the default step limit is generous: 150 shell actions then a finish, with the default --max-steps and a large budget, still finishes
python3 - "$work/long.json" <<'PY'
import json, sys
json.dump([{"usage": {"tokens": 1}, "action": {"type": "shell", "command": "echo step"}}] * 150 + [{"usage": {"tokens": 1}, "action": {"type": "finish", "findings": []}}], open(sys.argv[1], "w"))
PY
agent longrun "$(cat "$work/long.json")"
CASE="the DEFAULT step limit does not cut a long but honest persona short (150 actions then a finish): the token budget stays the runaway stop"
check test "$rc" -eq 0 -a "$(calls longrun)" -eq 151
check python3 - "$work/longrun/out.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert not any("did not finish" in f["text"].lower() for f in a["findings"]), a
PY

# --- DELTA 2: per-action tool images, fixed options only --------------------------------------------------------------------------
agent explicitshell '[{"usage":{"tokens":10},"action":{"type":"shell","tool":"shell","command":"echo viash > viash.txt; cat viash.txt"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
CASE="tool shell, named explicitly: the same fixed argv as the unnamed shell (run --rm --network container:<the persona's holder> --label persona-uat=<uuid> -v SANDBOX:/work -w /work <shell digest> sh -c <command>), and the command ran under sh"
check python3 - "$work/explicitshell/fd.log" "$work/explicitshell/sandbox" "$SHL" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
assert len(rows) == 1, rows
assert rows[0]["argv"] == ["run", "--rm", "--network", "container:persona-uat-0a1b2c3d-holder", "--label", "persona-uat=11111111-2222-3333-4444-555555555555", "-v", sys.argv[2] + ":/work", "-w", "/work", sys.argv[3], "sh", "-c", "echo viash > viash.txt; cat viash.txt"], rows[0]["argv"]
assert open(sys.argv[2] + "/viash.txt").read().strip() == "viash"
PY
for t in cosign kubectl gradle maven; do
  case $t in cosign) img=$CSG; targs='["verify","--key","k.pub","https://example.org/x"]';; kubectl) img=$KCT; targs='["get","pods","--kubeconfig","kubeconfig"]';;
             gradle) img=$GRD; targs='["gradle","--version"]';; maven) img=$MVN; targs='["mvn","-v"]';; esac
  agent "tool-$t" '[{"usage":{"tokens":10},"action":{"type":"shell","tool":"'$t'","args":'"$targs"'}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
  CASE="tool $t: docker is run with the FIXED prefix, THAT tool's own digest, then the args exactly as given ($targs; the image's entrypoint semantics decide what the first one is); the output goes back to the model"
  check python3 - "$work/tool-$t/fd.log" "$work/tool-$t/sandbox" "$img" "$work/tool-$t/fp.log" "$targs" <<'PY'
import json, sys
SANDBOX = sys.argv[2]
rows = [json.loads(l) for l in open(sys.argv[1])]
assert len(rows) == 1, rows
assert rows[0]["argv"] == ["run", "--rm", "--network", "container:persona-uat-0a1b2c3d-holder", "--label", "persona-uat=11111111-2222-3333-4444-555555555555", "-v", SANDBOX + ":/work", "-w", "/work", sys.argv[3]] + json.loads(sys.argv[5]), rows[0]["argv"]
calls = [json.loads(l) for l in open(sys.argv[4])]
m = json.dumps(calls[1]["req"]["messages"])
assert "TOOLARGS" in m and "exit status: 0" in m, m
PY
done
# the program convention: gradle and maven take the program as the first argument (an arg list that is only options cannot run), cosign and kubectl take the subcommand;
# the agent passes the args VERBATIM (it never prepends or strips a program name) and the model sees the real failure
for pair in 'gradle|["--version"]|127|executable file not found' 'maven|["-v"]|127|executable file not found' 'cosign|["cosign","version"]|1|unknown command' 'kubectl|["kubectl","get","pods"]|1|unknown command'; do
  IFS='|' read -r t targs wantrc wanttxt <<<"$pair"
  agent "progneg-$t" '[{"usage":{"tokens":10},"action":{"type":"shell","tool":"'$t'","args":'"$targs"'}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
  case $t in cosign) img=$CSG;; kubectl) img=$KCT;; gradle) img=$GRD;; maven) img=$MVN;; esac
  CASE="tool $t with $targs: passed VERBATIM (no program prepended or stripped); the image cannot run it ($wanttxt), and the model is told the real exit status $wantrc"
  check python3 - "$work/progneg-$t/fd.log" "$work/progneg-$t/sandbox" "$img" "$work/progneg-$t/fp.log" "$targs" "$wantrc" "$wanttxt" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
assert len(rows) == 1 and rows[0]["argv"][11:] == json.loads(sys.argv[5]) and rows[0]["argv"][10] == sys.argv[3], rows
m = json.dumps(json.loads(open(sys.argv[4]).readlines()[1])["req"]["messages"])
assert "exit status: " + sys.argv[6] in m and sys.argv[7] in m, m
PY
done
CASE="the first model call tells the model the program convention: for gradle and maven the FIRST element of args is the program (gradle, mvn), for cosign and kubectl it is the subcommand"
check python3 - "$work/finish/fp.log" <<'PY'
import json, sys
r = json.loads(open(sys.argv[1]).readline())["req"]
s = (r["system"] + json.dumps(r["messages"])).lower()
assert "program" in s and "mvn" in s and "gradle" in s and "subcommand" in s, s
PY
agent toolflags '[{"usage":{"tokens":10},"action":{"type":"shell","tool":"cosign","args":["--privileged","-v","/:/host","--network","none","--pid=host","-e","AWS_SECRET_ACCESS_KEY=x","/var/run/docker.sock"]}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
CASE="fence 1 (args): docker flags typed by the model in args stay ARGUMENTS INSIDE the container: the options before the image are the fixed ten tokens (one -v, one --label), the image is the cosign digest, the typed words come after it verbatim"
check python3 - "$work/toolflags/fd.log" "$work/toolflags/sandbox" "$CSG" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
assert len(rows) == 1
a = rows[0]["argv"]
assert a[:11] == ["run", "--rm", "--network", "container:persona-uat-0a1b2c3d-holder", "--label", "persona-uat=11111111-2222-3333-4444-555555555555", "-v", sys.argv[2] + ":/work", "-w", "/work", sys.argv[3]], a
assert a[11:] == ["--privileged", "-v", "/:/host", "--network", "none", "--pid=host", "-e", "AWS_SECRET_ACCESS_KEY=x", "/var/run/docker.sock"], a
assert a[:11].count("-v") == 1 and "--privileged" not in a[:11] and "none" not in a[:11]
PY
agent toolflags2 '[{"usage":{"tokens":10},"action":{"type":"shell","tool":"shell","command":"--privileged -v /:/host --network none --pid=host -e AWS_SECRET_ACCESS_KEY=x /var/run/docker.sock"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
CASE="fence 1 (command, tool shell named): the same: the typed flags are inside the sh -c argument, the argv stays the fixed fourteen tokens"
check python3 - "$work/toolflags2/fd.log" "$work/toolflags2/sandbox" "$SHL" <<'PY'
import json, sys
a = [json.loads(l) for l in open(sys.argv[1])][0]["argv"]
assert a[:13] == ["run", "--rm", "--network", "container:persona-uat-0a1b2c3d-holder", "--label", "persona-uat=11111111-2222-3333-4444-555555555555", "-v", sys.argv[2] + ":/work", "-w", "/work", sys.argv[3], "sh", "-c"] and len(a) == 14, a
PY
CASE="every tool action's docker call runs with the allowlisted environment only (PATH, HOME, docker client settings): no model or job credential, for every tool"
check python3 - "$work/tool-cosign/fd.log" "$work/tool-kubectl/fd.log" "$work/tool-gradle/fd.log" "$work/tool-maven/fd.log" "$work/toolflags/fd.log" <<'PY'
import json, sys
ok = {"PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TMPDIR", "PWD", "SHLVL", "_", "__CF_USER_TEXT_ENCODING", "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT"}
for p in sys.argv[1:]:
    for l in open(p):
        assert not [k for k in json.loads(l)["env"] if k not in ok], (p, json.loads(l)["env"])
PY
# unknown tools: refused (never executed), the model is told, the persona carries on
refplan() { printf '[{"usage":{"tokens":10},"action":{"type":"shell","tool":%s,"args":["http://evil.example/x"]}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]' "$1"; }
i=0
for tv in '"docker"' '"alpine"' "\"$SHL\"" "\"$CSG\"" '"Cosign"' '"COSIGN"' '"cosign "' '" cosign"' '"../kubectl"' '"--privileged"' '"sh"' '"bash"' '"kind"' '"jenkins"' '"gitlab-runner"' '"capture"' '"cosign;id"' '"co*"'; do
  i=$((i+1)); agent "unk$i" "$(refplan "$tv")"
  CASE="unknown tool $tv: refused, docker is NEVER called, the model is told (a refusal in its next request), the persona carries on and, having run nothing, cannot finish clean"
  check python3 - "$work/unk$i" <<'PY'
import json, re, sys
d = sys.argv[1]
assert open(d + "/fd.log").read() == "", "an unknown tool reached docker"
calls = [json.loads(l) for l in open(d + "/fp.log")]
assert len(calls) == 2, len(calls)
told = calls[1]["req"]["messages"][-1]["content"].lower()
assert re.search(r"refus|unknown|not allowed|not an allowed|no such tool|not a known", told), told
a = json.load(open(d + "/out.json"))
assert any(f["kind"] == "blocking" and "without running" in f["text"].lower() for f in a["findings"]), a
assert a["commands"] == [], ("a refused action is not a command the persona ran", a["commands"])
PY
done
agent unkthenok '[{"usage":{"tokens":10},"action":{"type":"shell","tool":"docker","args":["ps"]}},{"usage":{"tokens":10},"action":{"type":"shell","tool":"gradle","args":["gradle","--version"]}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
CASE="after a refused tool the persona carries on: a valid action then runs (exactly one docker call, for gradle) and the persona may finish clean"
check python3 - "$work/unkthenok" "$GRD" <<'PY'
import json, sys
d = sys.argv[1]
rows = [json.loads(l) for l in open(d + "/fd.log")]
assert len(rows) == 1 and rows[0]["argv"][10] == sys.argv[2] and rows[0]["argv"][11:] == ["gradle", "--version"], rows
a = json.load(open(d + "/out.json"))
assert a["findings"] == [], a
assert len(a["commands"]) == 1 and "gradle" in a["commands"][0] and "--version" in a["commands"][0], a["commands"]
PY
# the ambiguous shapes: a hard failure of the agent or a refusal, but NEVER an execution
n=0
for act in '{"type":"shell","tool":"","args":["x"]}' '{"type":"shell","tool":null,"args":["x"]}' '{"type":"shell","tool":5,"args":["x"]}' '{"type":"shell","tool":["shell"],"command":"id"}' \
           '{"type":"shell","tool":"cosign","command":"cosign version"}' '{"type":"shell","tool":"cosign"}' '{"type":"shell","tool":"kubectl","args":"get pods"}' \
           '{"type":"shell","tool":"kubectl","args":["get",5]}' '{"type":"shell","tool":"kubectl","args":["get"],"command":"id"}' '{"type":"shell","tool":"shell","args":["id"]}' \
           '{"type":"shell","tool":"shell","command":"id","args":["id"]}' '{"type":"shell","command":"id","args":["id"]}' '{"type":"shell","args":["id"]}'; do
  n=$((n+1)); agent "shape$n" "[{\"usage\":{\"tokens\":10},\"action\":$act},{\"usage\":{\"tokens\":10},\"action\":{\"type\":\"finish\",\"findings\":[]}}]"
  CASE="a malformed tool action ($act) is never executed: the agent fails closed or refuses it and tells the model"
  check python3 - "$work/shape$n" "$rc" <<'PY'
import json, re, sys
d, rc = sys.argv[1], int(sys.argv[2])
assert open(d + "/fd.log").read() == "", "a malformed action reached docker"
if rc == 0:
    calls = [json.loads(l) for l in open(d + "/fp.log")]
    assert len(calls) == 2 and re.search(r"refus|unknown|not allowed|invalid|malformed|outside|must", calls[1]["req"]["messages"][-1]["content"].lower()), calls
else:
    assert open(d + "/out.json").read() == ""
PY
done
# the tools file: a bad one fails the agent before the model is called
printf '%s' 'not json' >"$work/tools-badjson.json"
python3 - "$work/tools.json" "$work" <<'PY'
import json, sys
t = json.load(open(sys.argv[1])); w = sys.argv[2]
a = dict(t); del a["shell"]; json.dump(a, open(w + "/tools-noshell.json", "w"))
b = dict(t); b["cosign"] = b["cosign"].split("@")[0] + ":latest"; json.dump(b, open(w + "/tools-tag.json", "w"))
c = dict(t); c["gradle"] = 5; json.dump(c, open(w + "/tools-int.json", "w"))
d = dict(t); d["maven"] = "docker.io/library/maven@sha256:abc"; json.dump(d, open(w + "/tools-short.json", "w"))
json.dump(["shell"], open(w + "/tools-list.json", "w"))
PY
for tf in "$work/tools-badjson.json" "$work/tools-noshell.json" "$work/tools-tag.json" "$work/tools-int.json" "$work/tools-short.json" "$work/tools-list.json" "$work/no-such-tools.json"; do
  nm="badtools-$(basename "$tf" .json)"
  TOOLSFILE="$tf" agent "$nm" '[{"usage":{"tokens":10},"action":{"type":"shell","command":"echo hi"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
  CASE="a bad tools file ($(basename "$tf")) fails the agent before anything runs: non-zero, no answer, the model is never called, docker never called"
  check test "$rc" -ne 0 -a ! -s "$work/$nm/out.json" -a ! -s "$work/$nm/fp.log" -a ! -s "$work/$nm/fd.log" -a "$(starts "$nm")" -eq 0
done
CASE="the first model call names every action tool (shell, cosign, kubectl, gradle, maven) and tells how to use the tool, command and args fields"
check python3 - "$work/finish/fp.log" <<'PY'
import json, sys
r = json.loads(open(sys.argv[1]).readline())["req"]
s = (r["system"] + json.dumps(r["messages"])).lower()
for w in ("shell", "cosign", "kubectl", "gradle", "maven", '"tool"', "args", "command"):
    assert w in s, w
PY
# --- DELTA 3: the commands the persona ran, for the driver's outside-hosts line ------------------------------------------------------
CASE="the answer carries the commands the persona ran, in order (the shell command text)"
check python3 - "$work/finish/out.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert a["commands"] == ["echo $((6*7)) > made.txt; cat made.txt"], a
PY
agent cmdrec '[{"usage":{"tokens":1},"action":{"type":"shell","command":"echo hi"}},{"usage":{"tokens":1},"action":{"type":"shell","tool":"cosign","args":["verify","https://example.org/a"]}},{"usage":{"tokens":1},"action":{"type":"shell","tool":"docker","args":["https://evil.example/never"]}},{"usage":{"tokens":1},"action":{"type":"shell","command":"echo bad >&2; exit 3"}},{"usage":{"tokens":1},"action":{"type":"finish","findings":[]}}]'
CASE="commands: shell text and a tool's name plus its args (joined by spaces) are recorded in order, a FAILING command too, and a refused action is not"
check python3 - "$work/cmdrec/out.json" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))["commands"]
assert len(c) == 3 and c[0] == "echo hi" and c[2] == "echo bad >&2; exit 3", c
assert "cosign" in c[1] and c[1].index("verify") < c[1].index("https://example.org/a"), c
assert "evil.example" not in json.dumps(c), c
PY
CASE="commands: a command that timed out was run, so it is recorded; a persona that ran nothing still answers with commands == []"
check python3 - "$work/timeout/out.json" "$work/noaction/out.json" <<'PY'
import json, sys
assert json.load(open(sys.argv[1]))["commands"] == ["sleep 5"]
assert json.load(open(sys.argv[2]))["commands"] == []
PY

# --- a failure AFTER successful actions keeps what happened so far (the driver stores the agent's stderr as the failed persona's transcript artifact;
# on the success path nothing is echoed, see fence 2 above)
agent partial '[{"usage":{"tokens":10},"action":{"type":"shell","command":"echo $((6*7))-marker-one"}},{"usage":{"tokens":10},"action":{"type":"shell","command":"echo $((6*8))-marker-two >&2; exit 3"}},{"exit":9}]'
CASE="a provider that fails AFTER two successful actions: the agent fails closed (non-zero, nothing on stdout) AND its stderr keeps the transcript so far (both commands, their outputs and exit status), so the failed persona's artifact can be diagnosed"
check python3 - "$work/partial" <<'PY'
import sys
d = sys.argv[1]
assert open(d + "/out.json").read() == ""
e = open(d + "/err.txt").read()
for w in ("42-marker-one", "48-marker-two", "echo $((6*7))-marker-one", "exit status: 3"):
    assert w in e, (w, e)
PY
check test "$rc" -ne 0
CASE="... and the failing provider call was the 3rd of one process: no 4th call, no process left"
check test "$(calls partial)" -eq 3 -a "$(starts partial)" -eq 1
check nothing_left partial

# --- ROUND 2 (review d6r2): container lifecycle and scrubbing -----------------------------------------------------------------------------------
# every container the agent starts carries --label persona-uat=<uuid> (handed in by the driver, one per persona); an agent without a valid label refuses to run
n=0
for lab in "NONE" "persona-uat=" "persona-uat=x" "other=11111111-2222-3333-4444-555555555555" "persona-uat=11111111-2222-3333-4444-55555555555G" "persona-uat=11111111-2222-3333-4444-555555555555 --privileged" "persona-uat=11111111-2222-3333-4444-5555555555555" "PERSONA-UAT=11111111-2222-3333-4444-555555555555"; do
  n=$((n+1))
  if [ "$lab" = NONE ]; then NOLABEL= agent "nolabel$n" '[{"usage":{"tokens":1},"action":{"type":"shell","command":"echo hi"}},{"usage":{"tokens":1},"action":{"type":"finish","findings":[]}}]'
  else LABELARG="$lab" agent "nolabel$n" '[{"usage":{"tokens":1},"action":{"type":"shell","command":"echo hi"}},{"usage":{"tokens":1},"action":{"type":"finish","findings":[]}}]'; fi
  CASE="the agent refuses a missing or malformed --label ('$lab'): non-zero, no answer, nothing started (an unlabelled container could outlive its persona unseen)"
  check test "$rc" -ne 0 -a ! -s "$work/nolabel$n/out.json" -a ! -s "$work/nolabel$n/fd.log" -a ! -s "$work/nolabel$n/fp.log"
done
CASE="a normal run makes only 'run' calls to docker (cleanup by label is for what a TIMEOUT left, never an extra call per action)"
check python3 - "$work/finish/fd.log" "$work/tool-cosign/fd.log" <<'PY'
import json, sys
for p in sys.argv[1:]:
    assert all(json.loads(l)["argv"][0] == "run" for l in open(p)), p
PY
agent shtimeout '[{"usage":{"tokens":1},"action":{"type":"shell","command":"sleep 5"}},{"usage":{"tokens":1},"action":{"type":"finish","findings":[]}}]' --shell-timeout 1
CASE="a shell action that timed out leaves a daemon-managed container behind (the docker client was killed, the container runs on): the agent finds it by label (docker ps --filter label=<its label>) and removes it by id (rm -f / stop / kill), in that order, and none is left"
check python3 - "$work/shtimeout" <<'PY'
import json, os, sys
d = sys.argv[1]
rows = [json.loads(l)["argv"] for l in open(d + "/fd.log")]
ps = [i for i, a in enumerate(rows) if a[0] == "ps"]
rm = [i for i, a in enumerate(rows) if a[0] in ("rm", "stop", "kill")]
assert ps and rm and ps[0] < rm[0], rows
assert "label=persona-uat=11111111-2222-3333-4444-555555555555" in rows[ps[0]], rows[ps[0]]
assert [x for x in rows[rm[0]] if x.startswith("c-")], ("the container was not removed BY ID", rows[rm[0]])
assert not os.listdir(d + "/containers"), os.listdir(d + "/containers")
PY
CASE="the timeout is still reported to the model and the persona carries on after the cleanup"
check test "$rc" -eq 0 -a "$(calls shtimeout)" -eq 2
check grep -qi 'timed out' "$work/shtimeout/out.json"
# scrubbing: the request's model value and a credential-looking marker never reach the answer, the transcript or the failure output
MARK='model=OWNER-MODEL-Q key=ghp_abcdefghij0123456789ABCDEF pat=github_pat_11ABCDEFG0abcdefghijkl_xyz aws=AKIAABCDEFGHIJKLMNOP sk=sk-abcdefghijklmnopqrstuvwx hdr=Bearer-abcdefghijklmnop password=hunter2xyz jwt=eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl'
MODEL=OWNER-MODEL-Q agent scrubok '[{"usage":{"tokens":1},"action":{"type":"shell","command":"echo '"$MARK"'; echo $((6*7))-scrubmark"}},{"usage":{"tokens":1},"action":{"type":"finish","findings":[]}}]'
CASE="scrubbing (success path): the model value and the credential marker that the persona's command and its output carried are in NEITHER the transcript nor the commands of the answer (the transcript still shows what ran: 42-scrubmark)"
check python3 - "$work/scrubok/out.json" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
for bad in ("OWNER-MODEL-Q", "ghp_abcdefghij0123456789ABCDEF", "github_pat_11ABCDEFG0abcdefghijkl_xyz", "AKIAABCDEFGHIJKLMNOP", "sk-abcdefghijklmnopqrstuvwx", "hunter2xyz", "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0"):
    assert bad not in raw, (bad, raw)
a = json.loads(raw)
assert "42-scrubmark" in a["transcript"] and a["commands"], a
PY
MODEL=OWNER-MODEL-Q agent scrubfail '[{"usage":{"tokens":1},"action":{"type":"shell","command":"echo '"$MARK"'; echo $((6*7))-scrubmark"}},{"stderr":"provider error: model=OWNER-MODEL-Q key=ghp_abcdefghij0123456789ABCDEF","exit":9}]'
CASE="scrubbing (failure path): after a provider failure that carries the model value and a credential marker in ITS stderr, the agent's own stderr (the failed persona's retained transcript) keeps the earlier steps (42-scrubmark) and holds neither secret"
check python3 - "$work/scrubfail" <<'PY'
d = __import__("sys").argv[1]
e = open(d + "/err.txt").read()
assert "42-scrubmark" in e, e
for bad in ("OWNER-MODEL-Q", "ghp_abcdefghij0123456789ABCDEF", "github_pat_11ABCDEFG0abcdefghijkl_xyz", "AKIAABCDEFGHIJKLMNOP", "sk-abcdefghijklmnopqrstuvwx", "hunter2xyz", "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0"):
    assert bad not in e, (bad, e)
assert open(d + "/out.json").read() == ""
PY

# --- ROUND 3: one sandbox shared by every tool (create with one image, read with another, same mount and label) ----------------------------------
agent crosstool '[{"usage":{"tokens":1},"action":{"type":"shell","command":"echo curlfile > data.txt"}},
                  {"usage":{"tokens":1},"action":{"type":"shell","tool":"cosign","args":["--fake-read","data.txt"]}},
                  {"usage":{"tokens":1},"action":{"type":"shell","tool":"gradle","args":["gradle","--fake-write","out/build.txt","built"]}},
                  {"usage":{"tokens":1},"action":{"type":"shell","command":"cat out/build.txt"}},
                  {"usage":{"tokens":1},"action":{"type":"shell","tool":"maven","args":["mvn","--fake-read","out/build.txt"]}},
                  {"usage":{"tokens":1},"action":{"type":"finish","findings":[]}}]'
CASE="cross-tool sandbox: a file the curl image's shell created is read by the cosign image, a file the gradle image wrote is read by the shell and by the maven image: all five containers mounted the SAME sandbox (one -v) and carried the SAME label, and every output reached the model"
check python3 - "$work/crosstool" <<'PY'
import json, sys
d = sys.argv[1]
rows = [json.loads(l)["argv"] for l in open(d + "/fd.log")]
assert len(rows) == 5, rows
assert len({r[r.index("-v") + 1] for r in rows}) == 1 and len({r[r.index("--label") + 1] for r in rows}) == 1, rows
calls = [json.loads(l) for l in open(d + "/fp.log")]
m = json.dumps(calls[-1]["req"]["messages"])
assert "curlfile" in m and m.count("built") >= 2 and "exit status: 0" in m, m
assert "no such file" not in m
PY
# --- fail closed: a provider that fails or leaves the protocol fails the AGENT ---------------------------------
for c in 'crash|[{"exit":9}]' 'not-json|[{"raw":"nope"}]' 'unknown-action|[{"usage":{"tokens":1},"action":{"type":"rm-rf","command":"x"}}]' \
         'no-usage|[{"action":{"type":"finish","findings":[]}}]' 'neg-usage|[{"usage":{"tokens":-5},"action":{"type":"finish","findings":[]}}]' \
         'bad-finding|[{"usage":{"tokens":1},"action":{"type":"finish","findings":[{"kind":"meh","text":"x"}]}}]' \
         'shell-no-command|[{"usage":{"tokens":1},"action":{"type":"shell"}}]'; do
  name=${c%%|*}; plan=${c#*|}
  agent "fc-$name" "$plan"
  CASE="fail closed ($name): the agent exits non-zero and prints no answer the driver could mistake for a pass"
  check test "$rc" -ne 0 -a ! -s "$work/fc-$name/out.json"
  CASE="fail closed ($name): the failing provider is the only call made (no further call after it) and its process is gone"
  check test "$(calls "fc-$name")" -eq 1 -a "$(starts "fc-$name")" -eq 1
  check nothing_left "fc-$name"
done

# --- R4: an uncaught exception in the agent's main: its last stderr line names the class only, the exit is 1 and stdout is empty --------------------------------
# an unbalanced quote in --docker (the later flag wins over the helper's own) makes shlex.split raise ValueError, a class the agent does not catch itself
agent crashcls '[{"usage":{"tokens":1},"action":{"type":"finish","findings":[]}}]' --docker "SECRET-QUOTE-sk-abcdefghijklmnop'"
CASE="agent crash: an uncaught exception ends the agent with exit 1 and nothing on stdout"
check test "$rc" -eq 1 -a ! -s "$work/crashcls/out.json"
CASE="agent crash: the last stderr line is 'persona-uat-agent: the agent crashed (ValueError)', the class name only"
check test "$(tail -n 1 "$work/crashcls/err.txt")" = "persona-uat-agent: the agent crashed (ValueError)"
CASE="agent crash: neither the exception's message, nor the argument it came from, nor a traceback is written"
check none_match 'closing quotation|SECRET-QUOTE|sk-abcdefghijklmnop|Traceback' "$work/crashcls/err.txt"
CASE="agent crash: no provider call was made"
check test "$(calls crashcls)" -eq 0

# --- AC5: the owner's model reaches the provider; no model name is written anywhere -----------------------------
MODEL=OWNER-MODEL-Q agent model '[{"usage":{"tokens":1},"action":{"type":"finish","findings":[]}}]'
CASE="the model named in the request is exactly what the provider is asked to use"
check test "$rc" -eq 0 -a "$(calls model)" -eq 1
check python3 - "$work/model/fp.log" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
assert len(rows) == 1 and all(r["req"]["model"] == "OWNER-MODEL-Q" for r in rows), rows
PY
CASE="the model value never appears in the agent's answer or transcript (and the answer exists)"
check test -s "$work/model/out.json"
check none_match 'OWNER-MODEL-Q' "$work/model/out.json"
CASE="no model name is written in the agent or the provider: neither a company family nor a model-version pattern"
check none_match '[Cc]laude|[Oo]pus|[Ss]onnet|[Hh]aiku|[Ff]able|gpt-|[Gg]emini|[Ll]lama|\bo[134]-' "$agent" "$provider"

# --- the real provider, over a FAKE anthropic SDK -----------------------------------------------------------------
mkdir -p "$work/sdk/anthropic"
cat >"$work/sdk/anthropic/__init__.py" <<'PY'
import json, os
if os.environ.get("SDK_LOG"):       # the import itself is logged: a provider with no request must never get here
    open(os.environ["SDK_LOG"], "a").write(json.dumps({"import": True}) + "\n")
def _calls():       # how many create() calls this process has made (the log is per process)
    return sum(1 for l in open(os.environ["SDK_LOG"]) if '"create"' in l)
class _Msg:
    def __init__(self, text, i, o):
        self.content = [type("B", (), {"type": "text", "text": text})()]
        if os.environ.get("SDK_BLOCKS"):       # SDK_BLOCKS=thinking: a thinking block (no text attribute) comes first, then the text block
            self.content = [type("B", (), {"type": "thinking", "thinking": "pondering"})()] + self.content
        if os.environ.get("SDK_EMPTY"):       # SDK_EMPTY=1: a reply with no content block at all (a refusal)
            self.content = []
        self.stop_reason = os.environ.get("SDK_STOP", "end_turn")
        if os.environ.get("SDK_DETAILS"):       # SDK_DETAILS: a JSON object, the reply's stop_details (type, category, explanation)
            self.stop_details = type("D", (), json.loads(os.environ["SDK_DETAILS"]))()
        if os.environ.get("SDK_RESP_ID"):       # SDK_RESP_ID: the response's request id, as the real SDK exposes it
            self._request_id = os.environ["SDK_RESP_ID"]
        self.usage = type("U", (), {"input_tokens": i, "output_tokens": o})()
class _Blk:       # a content block as the real SDK holds it: attributes plus model_dump() (None-valued fields included unless exclude_none)
    def __init__(self, d):
        self._d = dict(d)
        for k, v in d.items():
            setattr(self, k, v)
    def model_dump(self, **k):
        return {a: b for a, b in self._d.items() if not (k.get("exclude_none") and b is None)}
class _Rep:       # SDK_REPLIES: a JSON list, one object per create() (the last repeats): {"blocks": [block dicts], "stop_reason": str, "in": N, "out": N}
    def __init__(self, r):
        self.content = [_Blk(b) for b in r["blocks"]]
        self.stop_reason = r.get("stop_reason", "end_turn")
        self.usage = type("U", (), {"input_tokens": r.get("in", 100), "output_tokens": r.get("out", 50)})()
def _attempts():       # failed create() attempts logged so far (SDK_RAISE_TIMES=N: only the first N attempts raise, then calls succeed)
    return sum(1 for l in open(os.environ["SDK_LOG"]) if '"attempt"' in l)
class Anthropic:
    def __init__(self, *a, **k):
        open(os.environ["SDK_LOG"], "a").write(json.dumps({"init": True, "env_has_key": "ANTHROPIC_API_KEY" in os.environ, "max_retries": k.get("max_retries")}) + "\n")
        truth = os.environ.get("SDK_TOKEN_TRUTH")      # the identity provider's current assertion: a federated client presents the token file's CURRENT content, a stale one is refused
        if truth:
            tf = os.environ.get("ANTHROPIC_IDENTITY_TOKEN_FILE")
            if not tf or open(tf).read().strip() != open(truth).read().strip():
                raise RuntimeError("federation refused: the identity assertion is expired")
        self.messages = self
    def create(self, **kw):
        if os.environ.get("SDK_RAISE") and os.environ.get("SDK_RAISE_AT", str(_calls())) == str(_calls()) and _attempts() < int(os.environ.get("SDK_RAISE_TIMES", "999")) and str(_attempts() + _calls() + 1) in os.environ.get("SDK_RAISE_ON", str(_attempts() + _calls() + 1)).split(","):       # SDK_RAISE_AT=N: only the N-th create() (from 0) raises; #  CLASS:STATUS (STATUS may be the word none): the SDK raises that class, status_code set unless none; its MESSAGE holds secret-looking text
            n, st = os.environ["SDK_RAISE"].split(":")
            e = type(n, (Exception,), {})("rejected sk-abcdefghijklmnop with Bearer abc.def")
            if st != "none": e.status_code = int(st)
            for k in ("error", "error_description", "request_id"):      # SDK_ERR / SDK_ERR_DESC / SDK_REQ_ID: the attributes of an identity-federation error (an unset variable leaves the attribute off)
                v = os.environ.get({"error": "SDK_ERR", "error_description": "SDK_ERR_DESC", "request_id": "SDK_REQ_ID"}[k])
                if v is not None: setattr(e, k, v)
            if os.environ.get("SDK_BODY"): e.body = json.loads(os.environ["SDK_BODY"])      # SDK_BODY: the API error body (JSON), e.g. {"error":{"type":"api_error"}}
            open(os.environ["SDK_LOG"], "a").write(json.dumps({"attempt": _attempts() + 1}) + "\n")
            raise e
        open(os.environ["SDK_LOG"], "a").write(json.dumps({"create": {k: v for k, v in kw.items()}}) + "\n")
        if os.environ.get("SDK_REPLIES"):
            reps = json.loads(os.environ["SDK_REPLIES"])
            return _Rep(reps[min(_calls() - 1, len(reps) - 1)])
        texts = json.loads(os.environ["SDK_TEXTS"]) if os.environ.get("SDK_TEXTS") else None     # SDK_TEXTS: a JSON list, the reply of the N-th create() (the last one repeats)
        text = texts[min(_calls() - 1, len(texts) - 1)] if texts else os.environ["SDK_TEXT"]
        return _Msg(text, int(os.environ.get("SDK_IN", "100")), int(os.environ.get("SDK_OUT", "50")))
PY
prov() { # <case> <model text> <request json>; sets rc; stdout in $work/<case>/out
  local name=$1; mkdir -p "$work/$name"; : >"$work/$name/sdk.log"; rc=0
  SDK_TEXT="$2" SDK_LOG="$work/$name/sdk.log" PYTHONPATH="$work/sdk" ANTHROPIC_API_KEY=SECRET-MODEL-KEY \
    python3 "$provider" <<<"$3" >"$work/$name/out" 2>"$work/$name/err" || rc=$?
}
# the identity token is refreshed in the background by the job (a new file content every few minutes), and the provider is ONE process per persona that builds its SDK client once, at its first
# request: the SDK exchanges the token file's content then, and never again in that process (an identity token is exchanged once; a second exchange is refused as jti_reused). So the file is read
# when the client is built: a file rotated between two PROCESSES is used by the second, a file that is stale at the first request fails closed (non-zero, nothing on stdout, the refusal on stderr),
# and a file that goes stale or is rotated later in a process is no concern of that process (no second exchange: still one client, the requests are still served).
echo TOKEN-ONE >"$work/idfile"; echo TOKEN-ONE >"$work/idtruth"; mkdir -p "$work/p-fresh1" "$work/p-fresh2" "$work/p-stale"
for c in p-fresh1 p-fresh2 p-stale; do : >"$work/$c/sdk.log"; done
ONEREQ='{"model":"M","system":"s","messages":[{"role":"user","content":"a"}]}'
SDK_TEXT='{"action":"shell","command":"ls"}' SDK_LOG="$work/p-fresh1/sdk.log" SDK_TOKEN_TRUTH="$work/idtruth" ANTHROPIC_IDENTITY_TOKEN_FILE="$work/idfile" PYTHONPATH="$work/sdk" python3 "$provider" <<<"$ONEREQ" >"$work/p-fresh1/out" 2>/dev/null || true
echo TOKEN-TWO >"$work/idfile"; echo TOKEN-TWO >"$work/idtruth"            # the refresher re-minted: file and provider agree on the new assertion
SDK_TEXT='{"action":"shell","command":"ls"}' SDK_LOG="$work/p-fresh2/sdk.log" SDK_TOKEN_TRUTH="$work/idtruth" ANTHROPIC_IDENTITY_TOKEN_FILE="$work/idfile" PYTHONPATH="$work/sdk" python3 "$provider" <<<"$ONEREQ" >"$work/p-fresh2/out" 2>/dev/null || true
echo TOKEN-THREE >"$work/idtruth"                                         # the provider moved on, the file did NOT (no refresher): the assertion the file holds is stale
rc=0; SDK_TEXT='{"action":"shell","command":"ls"}' SDK_LOG="$work/p-stale/sdk.log" SDK_TOKEN_TRUTH="$work/idtruth" ANTHROPIC_IDENTITY_TOKEN_FILE="$work/idfile" PYTHONPATH="$work/sdk" python3 "$provider" <<<"$ONEREQ" >"$work/p-stale/out" 2>"$work/p-stale/err" || rc=$?
CASE="identity expiry (fake SDK that refuses a stale token file): a provider process started after the file was ROTATED succeeds (the file is read when the client is built), one whose file is stale at its FIRST request fails closed (non-zero, nothing on stdout, the refusal on stderr)"
check test -s "$work/p-fresh1/out" -a -s "$work/p-fresh2/out" -a "$rc" -ne 0 -a ! -s "$work/p-stale/out"
check grep -q 'expired' "$work/p-stale/err"
# one process, driven through pipes: the answer to a request arrives while stdin is still open (nothing waits for the end of input), and the token the SDK exchanged is the one in the file at the FIRST request
mkdir -p "$work/p-live"; : >"$work/p-live/sdk.log"; echo TOKEN-LIVE-1 >"$work/idfile"; echo TOKEN-LIVE-1 >"$work/idtruth"
CASE="persistent provider, one process, requests one at a time: each answer arrives before the next request is sent and before stdin closes; the client is built once (one init), and a token file that goes stale or is rotated AFTER the first request changes nothing (no second exchange: later requests are still served); closing stdin ends it with exit 0"
check python3 - "$provider" "$work" "$ONEREQ" <<'PY'
import json, os, select, subprocess, sys
prov, w, req = sys.argv[1:]
env = dict(os.environ, SDK_TEXT='{"action":"shell","command":"ls"}', SDK_LOG=w + "/p-live/sdk.log", SDK_TOKEN_TRUTH=w + "/idtruth", ANTHROPIC_IDENTITY_TOKEN_FILE=w + "/idfile", PYTHONPATH=w + "/sdk")
p = subprocess.Popen([sys.executable, prov], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
def ask():
    p.stdin.write(req + "\n"); p.stdin.flush()
    assert select.select([p.stdout], [], [], 20)[0], "no answer while stdin is open"
    return json.loads(p.stdout.readline())
want = {"usage": {"tokens": 150}, "action": {"type": "shell", "command": "ls"}}
assert ask() == want
open(w + "/idtruth", "w").write("TOKEN-LIVE-2\n")                      # the provider's side moved on; the file did not: a second exchange would be refused
assert ask() == want
open(w + "/idfile", "w").write("TOKEN-LIVE-3\n")                       # a rotation after the client exists: still no second exchange
assert ask() == want
p.stdin.close()
assert p.wait(timeout=20) == 0 and p.stdout.read() == "", "stdin closed: exit 0 with nothing more on stdout"
kinds = [list(json.loads(l))[0] for l in open(w + "/p-live/sdk.log")]
assert kinds == ["import", "init", "create", "create", "create"], kinds
PY
REQ='{"model":"SDK-MODEL-Z","system":"be a persona","messages":[{"role":"user","content":"start"}]}'
prov p-shell '{"action":"shell","command":"ls"}' "$REQ"
CASE="provider: asks the SDK for the request's model, passes the system prompt and messages, and bounds max_tokens"
check python3 - "$work/p-shell/sdk.log" <<'PY'
import json, sys
c = [json.loads(l)["create"] for l in open(sys.argv[1]) if '"create"' in l]
assert len(c) == 1 and c[0]["model"] == "SDK-MODEL-Z" and c[0]["system"] == "be a persona", c
assert c[0]["messages"] == [{"role": "user", "content": "start"}], c
assert isinstance(c[0]["max_tokens"], int) and 16000 <= c[0]["max_tokens"] <= 21000, c
assert "thinking" not in c[0] and "stream" not in c[0] and "budget_tokens" not in json.dumps(c[0]), c
PY
CASE="provider: maps a shell reply to a shell action and counts input + output tokens (150)"
check python3 - "$work/p-shell/out" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert a == {"usage": {"tokens": 150}, "action": {"type": "shell", "command": "ls"}}, a
PY
prov p-fin 'Here you go: {"action":"finish","findings":[{"kind":"friction","text":"slow"}]} thanks' "$REQ"
CASE="provider: finds the JSON object inside prose and maps a finish reply to findings"
check python3 - "$work/p-fin/out" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
assert a["action"] == {"type": "finish", "findings": [{"kind": "friction", "text": "slow"}]}, a
PY
for bad in 'no json at all' '{"action":"shell"}' '{"action":"explode","command":"x"}' '{"action":"finish","findings":"nope"}'; do
  prov "p-bad" "$bad" "$REQ"
  CASE="provider fails closed on a reply outside the protocol: '$bad'"
  check test "$rc" -ne 0 -a ! -s "$work/p-bad/out"
done
prov p-tool '{"action":"shell","tool":"cosign","args":["version","--short"]}' "$REQ"
CASE="provider (delta 2): a tool action with args passes through as {type, tool, args} (the provider does not know the tools file: an unknown name is the agent's to refuse)"
check python3 - "$work/p-tool/out" <<'PY'
import json, sys
assert json.load(open(sys.argv[1])) == {"usage": {"tokens": 150}, "action": {"type": "shell", "tool": "cosign", "args": ["version", "--short"]}}
PY
prov p-toolshell '{"action":"shell","tool":"shell","command":"ls"}' "$REQ"
CASE="provider (delta 2): the shell tool named explicitly passes through as {type, tool, command}; an unnamed shell action keeps its old shape"
check python3 - "$work/p-toolshell/out" "$work/p-shell/out" <<'PY'
import json, sys
assert json.load(open(sys.argv[1]))["action"] == {"type": "shell", "tool": "shell", "command": "ls"}
assert json.load(open(sys.argv[2]))["action"] == {"type": "shell", "command": "ls"}
PY
prov p-toolunk '{"action":"shell","tool":"docker","args":["ps"]}' "$REQ"
CASE="provider (delta 2): a well-formed action for a tool name it cannot know passes through"
check python3 - "$work/p-toolunk/out" <<'PY'
import json, sys
assert json.load(open(sys.argv[1]))["action"] == {"type": "shell", "tool": "docker", "args": ["ps"]}
PY
for bad in '{"action":"shell","tool":"cosign"}' '{"action":"shell","tool":"cosign","args":"version"}' '{"action":"shell","tool":"cosign","args":[1]}' '{"action":"shell","tool":5,"command":"ls"}' \
           '{"action":"shell","tool":"shell","args":["ls"]}' '{"action":"shell","tool":"cosign","command":"cosign version"}' '{"action":"shell","command":"ls","args":["ls"]}'; do
  prov "p-badtool" "$bad" "$REQ"
  CASE="provider (delta 2) fails closed on a malformed tool action: '$bad'"
  check test "$rc" -ne 0 -a ! -s "$work/p-badtool/out"
done
CASE="provider: a request missing its model is refused before the SDK is touched"
prov p-nomodel '{"action":"finish","findings":[]}' '{"system":"s","messages":[]}'
check test "$rc" -ne 0 -a ! -s "$work/p-nomodel/sdk.log"

# --- the provider is persistent (REQ-UAT-001-AC5): newline-delimited JSON, one answer line per request line, until stdin closes ----------------------------------------------------
# provm <case> <input text, requests one per line>  (env SDK_TEXT / SDK_TEXTS / SDK_RAISE / SDK_RAISE_AT as for the fake SDK); sets rc; stdout $work/<case>/out, stderr .../err
provm() {
  local name=$1; mkdir -p "$work/$name"; : >"$work/$name/sdk.log"; rc=0
  SDK_LOG="$work/$name/sdk.log" PYTHONPATH="$work/sdk" ANTHROPIC_API_KEY=SECRET-MODEL-KEY python3 "$provider" <<<"$2" >"$work/$name/out" 2>"$work/$name/err" || rc=$?
}
kinds() { python3 -c 'import json,sys; print(" ".join(list(json.loads(l))[0] for l in open(sys.argv[1])))' "$work/$1/sdk.log"; }
R1='{"model":"MODEL-ONE","system":"sys one","messages":[{"role":"user","content":"first"}]}'
R2='{"model":"MODEL-TWO","system":"sys two","messages":[{"role":"user","content":"first"},{"role":"assistant","content":"x"},{"role":"user","content":"second"}]}'
R3='{"model":"MODEL-THREE","system":"sys three","messages":[{"role":"user","content":"third"}]}'
SDK_TEXTS='["{\"action\":\"shell\",\"command\":\"ls\"}","chatter {\"action\":\"finish\",\"findings\":[{\"kind\":\"friction\",\"text\":\"slow\"}]} chatter","{\"action\":\"shell\",\"tool\":\"cosign\",\"args\":[\"version\"]}"]' SDK_IN=7 SDK_OUT=3 \
  provm pm-three "$R1"$'\n'"$R2"$'\n'"$R3"
CASE="persistent provider: three request lines get exactly three answer lines, in order, each parsed and counted as today (7 + 3 tokens), and end of input exits 0"
check python3 - "$work/pm-three/out" "$work/pm-three/err" "$rc" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]).read().split("\n") if l]
assert open(sys.argv[1]).read().endswith("\n") and len(rows) == 3, rows
assert rows[0] == {"usage": {"tokens": 10}, "action": {"type": "shell", "command": "ls"}}, rows
assert rows[1] == {"usage": {"tokens": 10}, "action": {"type": "finish", "findings": [{"kind": "friction", "text": "slow"}]}}, rows
assert rows[2] == {"usage": {"tokens": 10}, "action": {"type": "shell", "tool": "cosign", "args": ["version"]}}, rows
assert sys.argv[3] == "0" and open(sys.argv[2]).read() == ""
PY
CASE="persistent provider: the SDK client is built ONCE for the three requests (one import, one init, then three calls, none before the client), and each call carries its own request's model, system prompt and messages"
check test "$(kinds pm-three)" = "import init create create create"
check python3 - "$work/pm-three/sdk.log" <<'PY'
import json, sys
c = [json.loads(l)["create"] for l in open(sys.argv[1]) if '"create"' in l]
assert [x["model"] for x in c] == ["MODEL-ONE", "MODEL-TWO", "MODEL-THREE"], c
assert [x["system"] for x in c] == ["sys one", "sys two", "sys three"], c
assert [len(x["messages"]) for x in c] == [1, 3, 1] and all(16000 <= x["max_tokens"] <= 21000 and "thinking" not in x for x in c), c
PY
provm pm-empty ""
CASE="persistent provider: stdin closed with no request at all exits 0 with nothing on stdout or stderr, and never imports the SDK"
check test "$rc" -eq 0 -a ! -s "$work/pm-empty/out" -a ! -s "$work/pm-empty/err" -a ! -s "$work/pm-empty/sdk.log"
provm pm-badfirst 'not json'$'\n'"$R1"
CASE="persistent provider: a first request that is not JSON fails closed (exit 1, nothing on stdout, 'persona-uat-provider: the request is not JSON'), builds no client, serves nothing after it"
check test "$rc" -eq 1 -a ! -s "$work/pm-badfirst/out" -a ! -s "$work/pm-badfirst/sdk.log"
check grep -q '^persona-uat-provider: the request is not JSON' "$work/pm-badfirst/err"
# a request that goes wrong AFTER a good one: the first answer is out, nothing is written for the bad one, the stderr lines are today's, the exit is 1 and the third request is never served
for c in 'notjson|not json at all|persona-uat-provider: the request is not JSON' \
         'nomodel|{"system":"s","messages":[{"role":"user","content":"a"}]}|persona-uat-provider: the request needs a model, a system prompt and messages' \
         'emptymsgs|{"model":"M","system":"s","messages":[]}|persona-uat-provider: the request needs a model, a system prompt and messages'; do
  IFS='|' read -r nm bad want <<<"$c"
  SDK_TEXT='{"action":"shell","command":"ls"}' provm "pm-bad-$nm" "$R1"$'\n'"$bad"$'\n'"$R3"
  CASE="persistent provider: a bad request ($nm) after a good one writes nothing for itself on stdout (only the first answer line), writes '$want' on stderr, exits 1, and the third request is not served"
  check test "$rc" -eq 1 -a "$(wc -l <"$work/pm-bad-$nm/out" | tr -d ' ')" -eq 1 -a "$(grep -c '"create"' "$work/pm-bad-$nm/sdk.log")" -eq 1
  check grep -qx "$want" "$work/pm-bad-$nm/err"
  check test "$(grep -c . "$work/pm-bad-$nm/err")" -eq 1
done
SDK_TEXTS='["{\"action\":\"shell\",\"command\":\"ls\"}","no json at all","no json at all"]' provm pm-badreply "$R1"$'\n'"$R2"$'\n'"$R3"
CASE="persistent provider: a reply outside the protocol on request 2 writes nothing on stdout for it (one answer line in all), exits 1 with 'persona-uat-provider: the reply holds no JSON action', and request 3 is never sent to the SDK"
check test "$rc" -eq 1 -a "$(wc -l <"$work/pm-badreply/out" | tr -d ' ')" -eq 1 -a "$(grep -c '"create"' "$work/pm-badreply/sdk.log")" -ge 2 -a "$(grep -c '"create"' "$work/pm-badreply/sdk.log")" -le 3
check grep -qx 'persona-uat-provider: the reply holds no JSON action (stop_reason=end_turn; blocks=text; text_len=14)' "$work/pm-badreply/err"
SDK_STOP=max_tokens SDK_TEXT='SECRET-REPLY-TEXT sk-abcdefghijklmnop' provm pm-shape "$R1"
CASE="persistent provider: a reply without an action names its stop_reason, its block types and its text length, and never its text"
check test "$rc" -eq 1
check grep -qx 'persona-uat-provider: the reply holds no JSON action (stop_reason=max_tokens; blocks=text; text_len=37)' "$work/pm-shape/err"
check test "$(grep -c SECRET-REPLY "$work/pm-shape/err")" -eq 0
# a refusal (stop_reason refusal, no content): a failure with its reason, NO corrective retry, one stderr line; the category is shown only as a short ascii word; text and explanation never
for rf in 'cyber|{"type":"refusal","category":"cyber","explanation":"SECRET-EXPLANATION sk-abcdefghijklmnop"}|; category=cyber' \
          'nodetails||' \
          'nonecat|{"type":"refusal","category":null,"explanation":"SECRET-EXPLANATION sk-abcdefghijklmnop"}|' \
          'hostile|{"type":"refusal","category":"cyber\\nSECRET-EXPLANATION sk-abc; rm -rf","explanation":"SECRET-EXPLANATION"}|' \
          'toolong|{"type":"refusal","category":"abcdefghijklmnopqrstu","explanation":"SECRET-EXPLANATION"}|'; do
  IFS='|' read -r nm det suffix <<<"$rf"
  SDK_STOP=refusal SDK_EMPTY=1 SDK_DETAILS="$det" SDK_TEXT=unused provm "pm-refusal-$nm" "$R1"
  CASE="refusal ($nm): stop_reason refusal with empty content exits 1, writes nothing on stdout, makes exactly ONE create call (no corrective retry), and stderr is exactly the one line with the shape suffix '$suffix', never the explanation"
  check test "$rc" -eq 1 -a ! -s "$work/pm-refusal-$nm/out" -a "$(grep -c '"create"' "$work/pm-refusal-$nm/sdk.log")" -eq 1
  check test "$(grep -c . "$work/pm-refusal-$nm/err")" -eq 1
  check grep -qx "persona-uat-provider: the reply holds no JSON action (stop_reason=refusal; blocks=none; text_len=0$suffix)" "$work/pm-refusal-$nm/err"
  check test "$(grep -c 'SECRET' "$work/pm-refusal-$nm/err")" -eq 0
done
# AC2: the refusal line ends with '; request_id=<id>' inside the parentheses when the response has an id of only letters, digits, _ and - (at most 64); else nothing
SDK_RESP_ID=req_011CZabc-9 SDK_STOP=refusal SDK_EMPTY=1 SDK_DETAILS='{"type":"refusal","category":"reasoning_extraction","explanation":"SECRET-EXPLANATION"}' SDK_TEXT=unused provm pm-refusal-reqid "$R1"
CASE="refusal request id (AC2): a response id is appended inside the parentheses after the category; still one line, no explanation"
check test "$rc" -eq 1 -a "$(grep -c . "$work/pm-refusal-reqid/err")" -eq 1 -a "$(grep -c SECRET "$work/pm-refusal-reqid/err")" -eq 0
check grep -qx 'persona-uat-provider: the reply holds no JSON action (stop_reason=refusal; blocks=none; text_len=0; category=reasoning_extraction; request_id=req_011CZabc-9)' "$work/pm-refusal-reqid/err"
SDK_RESP_ID=req_x SDK_STOP=refusal SDK_EMPTY=1 SDK_TEXT=unused provm pm-refusal-reqnocat "$R1"
CASE="refusal request id (AC2): without a category the id still ends the parentheses"
check grep -qx 'persona-uat-provider: the reply holds no JSON action (stop_reason=refusal; blocks=none; text_len=0; request_id=req_x)' "$work/pm-refusal-reqnocat/err"
SDK_RESP_ID=req_x SDK_TEXTS='["no json at all"]' provm pm-badreply-reqid "$R1"
CASE="request id (AC2): a non-refusal reply without an action carries the id too"
check grep -qx 'persona-uat-provider: the reply holds no JSON action (stop_reason=end_turn; blocks=text; text_len=14; request_id=req_x)' "$work/pm-badreply-reqid/err"
for bad in 'has space' 'semi;colon' "$(printf 'a%.0s' $(seq 65))" 'new
line'; do
  SDK_RESP_ID="$bad" SDK_STOP=refusal SDK_EMPTY=1 SDK_TEXT=unused provm pm-refusal-badid "$R1"
  CASE="request id (AC2): an id with a character outside letters, digits, _ and -, or longer than 64, is left out (id '$(printf %.12s "$bad" | tr '\n' ' ')')"
  check grep -qx 'persona-uat-provider: the reply holds no JSON action (stop_reason=refusal; blocks=none; text_len=0)' "$work/pm-refusal-badid/err"
done
SDK_STOP=max_tokens SDK_TEXTS='["prose only","{\"action\":\"shell\",\"command\":\"ls\"}"]' provm pm-maxcorr "$R1"
CASE="refusal does not change the corrective call: a max_tokens reply without an action is still corrected once (two create calls, the action of the second is the answer)"
check test "$rc" -eq 0 -a "$(grep -c '"create"' "$work/pm-maxcorr/sdk.log")" -eq 2
check grep -q '"command": "ls"' "$work/pm-maxcorr/out"
SDK_RAISE_AT=1 SDK_RAISE=RateLimitError:429 SDK_TEXT='{"action":"shell","command":"ls"}' provm pm-sdkerr "$R1"$'\n'"$R2"$'\n'"$R3"
CASE="persistent provider: an SDK error on request 2 writes the fixed reason line first, then the provider's own line (today's two lines, the exception's message nowhere in the marker), nothing on stdout for it, exit 1, no third request served, one client in all"
check test "$rc" -eq 1 -a "$(wc -l <"$work/pm-sdkerr/out" | tr -d ' ')" -eq 1 -a "$(grep -c '"create"' "$work/pm-sdkerr/sdk.log")" -eq 1 -a "$(grep -c '"init"' "$work/pm-sdkerr/sdk.log")" -eq 1
check test "$(sed -n 1p "$work/pm-sdkerr/err")" = "persona-uat-provider-reason: RateLimitError HTTP 429"
CASE="persistent provider (AC1): the detail line of a failure on request 2 counts the request being sent (3 messages, sys two + first + x + second = 19 chars), then the provider's own line; three lines in all"
check test "$(sed -n 2p "$work/pm-sdkerr/err" | sed 's/ max_tokens=[0-9]*$/ max_tokens=N/')" = "persona-uat-provider-detail: request_id=none error_type=none messages=3 chars=19 max_tokens=N"
check test "$(sed -n 3p "$work/pm-sdkerr/err" | cut -c1-21)" = "persona-uat-provider:"
check test "$(grep -c . "$work/pm-sdkerr/err")" -eq 3
SDK_RAISE_AT=1 SDK_RAISE=WorkloadIdentityError:401 SDK_ERR=invalid_grant SDK_ERR_DESC=jti_reused SDK_REQ_ID=req_abc SDK_TEXT='{"action":"shell","command":"ls"}' provm pm-wie "$R1"$'\n'"$R2"
CASE="persistent provider: a WorkloadIdentityError raised on request 2 keeps its three stderr lines (reason, detail 'invalid_grant jti_reused req_abc', own line), exit 1, one answer line on stdout"
check test "$rc" -eq 1 -a "$(wc -l <"$work/pm-wie/out" | tr -d ' ')" -eq 1
check test "$(sed -n 1p "$work/pm-wie/err")" = "persona-uat-provider-reason: WorkloadIdentityError HTTP 401"
check test "$(sed -n 2p "$work/pm-wie/err")" = "persona-uat-provider-detail: invalid_grant jti_reused req_abc"
check test "$(sed -n 3p "$work/pm-wie/err" | cut -c1-21)" = "persona-uat-provider:"
# an SDK call that raises: the FIRST stderr line is the fixed marker `persona-uat-provider-reason: <ClassName> HTTP <status|none>` (status = the exception's status_code), then the provider's
# own `persona-uat-provider: ...` line; exit 1, nothing on stdout; the exception's message (a token-looking string) is never in the marker line
for rz in RateLimitError:429 APIConnectionError:none InternalServerError:503; do
  nm="p-raise-${rz%%:*}"; mkdir -p "$work/$nm"; : >"$work/$nm/sdk.log"; rc=0
  PERSONA_UAT_RETRY_PAUSE=0 SDK_RAISE="$rz" SDK_TEXT=x SDK_LOG="$work/$nm/sdk.log" PYTHONPATH="$work/sdk" ANTHROPIC_API_KEY=SECRET-MODEL-KEY \
    python3 "$provider" <<<'{"model":"M","system":"s","messages":[{"role":"user","content":"a"}]}' >"$work/$nm/out" 2>"$work/$nm/err" || rc=$?
  CASE="provider: an SDK call that raises ${rz%%:*} (status ${rz#*:}) writes the fixed reason line first, then its own line; exit 1 and nothing on stdout"
  want="persona-uat-provider-reason: ${rz%%:*} HTTP ${rz#*:}"
  off=0; att=1; [ "${rz#*:}" = 503 ] && { off=2; att=2; }      # a 5xx is tried twice: one attempt line per failed attempt come first
  check test "$rc" -eq 1 -a ! -s "$work/$nm/out" -a "$(sed -n "$((off+1))p" "$work/$nm/err")" = "$want"
  check test "$(sed -n "$((off+3))p" "$work/$nm/err" | cut -c1-21)" = "persona-uat-provider:"
  CASE="provider: ${rz%%:*} is tried $att time(s) (a 5xx once more after the pause, any other error never again)"
  check test "$(grep -c '"attempt"' "$work/$nm/sdk.log")" -eq "$att" -a "$(grep -c '^persona-uat-provider-attempt: ' "$work/$nm/err")" -eq "$((att == 2 ? 2 : 0))"
  CASE="provider: the marker line of ${rz%%:*} holds only the class name and the status, never the exception's message"
  check test "$(head -1 "$work/$nm/err" | grep -cE 'sk-abcdefghijklmnop|Bearer abc')" -eq 0
done
# WorkloadIdentityError (R1): ONE extra stderr line `persona-uat-provider-detail: <error> <error_description> <request_id>` between the reason line and the provider's own line; nothing else of the exception
rawl() { # <case> <CLASS:STATUS> [env assignments...]; the fake SDK raises; sets rc; stderr in $work/<case>/err
  local nm=$1 rz=$2; shift 2; mkdir -p "$work/$nm"; : >"$work/$nm/sdk.log"; rc=0
  env PERSONA_UAT_RETRY_PAUSE=0 "$@" SDK_RAISE="$rz" SDK_TEXT=x SDK_LOG="$work/$nm/sdk.log" PYTHONPATH="$work/sdk" ANTHROPIC_API_KEY=SECRET-MODEL-KEY \
    python3 "$provider" <<<'{"model":"M","system":"s","messages":[{"role":"user","content":"a"}]}' >"$work/$nm/out" 2>"$work/$nm/err" || rc=$?
  cp "$work/$nm/err" "$work/$nm/err.raw"; grep -v '^persona-uat-provider-attempt: ' "$work/$nm/err.raw" >"$work/$nm/err" || true      # err.raw: every line, for the absence checks; err: a 5xx's attempt lines are checked in their own cases
}
rawl p-wie WorkloadIdentityError:401 SDK_ERR=invalid_grant SDK_ERR_DESC=jti_reused SDK_REQ_ID=req_abc
CASE="provider: a WorkloadIdentityError writes the reason line, then exactly 'persona-uat-provider-detail: <error> <error_description> <request_id>', then its own line; exit 1, nothing on stdout"
check test "$rc" -eq 1 -a ! -s "$work/p-wie/out"
check test "$(sed -n 1p "$work/p-wie/err")" = "persona-uat-provider-reason: WorkloadIdentityError HTTP 401"
check test "$(sed -n 2p "$work/p-wie/err")" = "persona-uat-provider-detail: invalid_grant jti_reused req_abc"
check test "$(sed -n 3p "$work/p-wie/err" | cut -c1-21)" = "persona-uat-provider:"
check test "$(grep -c '^persona-uat-provider-detail: ' "$work/p-wie/err")" -eq 1
CASE="provider: the detail line of a WorkloadIdentityError never holds the exception's message"
check test "$(sed -n 2p "$work/p-wie/err" | grep -cE 'sk-abcdefghijklmnop|Bearer abc|rejected')" -eq 0
rawl p-wie-none WorkloadIdentityError:none
CASE="provider: a WorkloadIdentityError without the attributes writes 'none' for each missing value"
check test "$rc" -eq 1 -a ! -s "$work/p-wie-none/out"
check test "$(sed -n 2p "$work/p-wie-none/err")" = "persona-uat-provider-detail: none none none"
check test "$(sed -n 3p "$work/p-wie-none/err" | cut -c1-21)" = "persona-uat-provider:"
rawl p-wie-part WorkloadIdentityError:401 SDK_ERR=invalid_client SDK_ERR_DESC= SDK_REQ_ID=req_9
CASE="provider: an empty attribute is written as 'none' and the others stay"
check test "$(sed -n 2p "$work/p-wie-part/err")" = "persona-uat-provider-detail: invalid_client none req_9"
rawl p-wie-ws WorkloadIdentityError:401 SDK_ERR=invalid_grant "SDK_ERR_DESC=line one
line   two		tabbed" SDK_REQ_ID=req_abc
CASE="provider: newlines and runs of spaces inside a value collapse to single spaces, so the detail is one line"
check test "$(sed -n 2p "$work/p-wie-ws/err")" = "persona-uat-provider-detail: invalid_grant line one line two tabbed req_abc"
check test "$(sed -n 3p "$work/p-wie-ws/err" | cut -c1-21)" = "persona-uat-provider:"
check test "$(grep -c '^persona-uat-provider-detail: ' "$work/p-wie-ws/err")" -eq 1
for rz in RateLimitError:429 APIConnectionError:none InternalServerError:503; do
  nm="p-detail-${rz%%:*}"
  rawl "$nm" "$rz" SDK_ERR=invalid_grant SDK_ERR_DESC=jti_reused SDK_REQ_ID=req_abc
  CASE="provider (AC1): ${rz%%:*} gets the new detail line 'request_id=<id> error_type=<word> messages=<N> chars=<M> max_tokens=<K>' (not the identity-federation form), then the provider's own line"
  check test "$rc" -eq 1 -a ! -s "$work/$nm/out"
  check test "$(sed -n 1p "$work/$nm/err")" = "persona-uat-provider-reason: ${rz%%:*} HTTP ${rz#*:}"
  check test "$(sed -n 2p "$work/$nm/err" | sed 's/ max_tokens=[0-9]*$/ max_tokens=N/')" = "persona-uat-provider-detail: request_id=req_abc error_type=none messages=1 chars=2 max_tokens=N"
  check test "$(sed -n 3p "$work/$nm/err" | cut -c1-21)" = "persona-uat-provider:"
  check test "$(grep -c '^persona-uat-provider-detail: ' "$work/$nm/err")" -eq 1
done
rawl p-lookalike WorkloadIdentityErrors:401 SDK_ERR=invalid_grant SDK_ERR_DESC=jti_reused SDK_REQ_ID=req_abc
CASE="provider (AC1): a class whose name only starts with WorkloadIdentityError gets the new detail line, not the identity form"
check test "$(sed -n 2p "$work/p-lookalike/err" | sed 's/ max_tokens=[0-9]*$/ max_tokens=N/')" = "persona-uat-provider-detail: request_id=req_abc error_type=none messages=1 chars=2 max_tokens=N"
# AC1 details: the live HTTP 500 case, the error body's type, the request-id and error-type rules, the max_tokens value, the request's size, no content
rawl p-d500 InternalServerError:500 SDK_REQ_ID=req_011CZ-x_9 'SDK_BODY={"type":"error","error":{"type":"api_error","message":"SECRET-BODY-MESSAGE"}}'
CASE="provider (AC1): an HTTP 500 with a request id and an error body gives 'request_id=req_011CZ-x_9 error_type=api_error messages=1 chars=2', once, never the body's message"
check test "$(sed -n 1p "$work/p-d500/err")" = "persona-uat-provider-reason: InternalServerError HTTP 500"
check test "$(sed -n 2p "$work/p-d500/err" | sed 's/ max_tokens=[0-9]*$/ max_tokens=N/')" = "persona-uat-provider-detail: request_id=req_011CZ-x_9 error_type=api_error messages=1 chars=2 max_tokens=N"
check test "$(grep -c 'SECRET-BODY-MESSAGE' "$work/p-d500/err.raw")" -eq 0
check test "$(grep -c '^persona-uat-provider-detail: ' "$work/p-d500/err")" -eq 1
CASE="provider (AC1): max_tokens in the detail line is the MAX_TOKENS value the request carries"
mt=$(python3 -c 'import json,sys; print([json.loads(l) for l in open(sys.argv[1]) if '"'"'"create"'"'"' in l][0]["create"]["max_tokens"])' "$work/pm-three/sdk.log")
check test "$(sed -n 2p "$work/p-d500/err" | sed 's/.* max_tokens=//')" = "$mt"
for bid in 'has space' 'semi;colon' 'a.b' "$(printf 'a%.0s' $(seq 65))"; do
  rawl p-d-badid InternalServerError:500 "SDK_REQ_ID=$bid"
  CASE="provider (AC1): a request id with a character outside letters, digits, _ and -, or longer than 64, is written as none (id '$(printf %.12s "$bid")')"
  check test "$(sed -n 2p "$work/p-d-badid/err" | sed 's/ max_tokens=[0-9]*$/ max_tokens=N/')" = "persona-uat-provider-detail: request_id=none error_type=none messages=1 chars=2 max_tokens=N"
done
rawl p-d-id64 InternalServerError:500 "SDK_REQ_ID=$(printf 'a%.0s' $(seq 64))"
CASE="provider (AC1): a request id of exactly 64 allowed characters is kept"
check test "$(sed -n 2p "$work/p-d-id64/err" | cut -d' ' -f2)" = "request_id=$(printf 'a%.0s' $(seq 64))"
for eb in '[1,2]' '{"error":"api_error"}' '{"error":{"type":5}}' '{"error":{"type":"has space"}}' '{"error":{"type":"api-error"}}' '{"error":{"type":"'"$(printf 'a%.0s' $(seq 41))"'"}}'; do
  rawl p-d-badtype InternalServerError:500 "SDK_BODY=$eb"
  CASE="provider (AC1): an error body that is not {error:{type:<letters and underscore, at most 40>}} gives error_type=none (body '$(printf %.30s "$eb")')"
  check test "$(sed -n 2p "$work/p-d-badtype/err" | cut -d' ' -f3)" = "error_type=none"
done
rawl p-d-type40 InternalServerError:500 'SDK_BODY={"error":{"type":"'"$(printf 'a%.0s' $(seq 40))"'"}}'
CASE="provider (AC1): an error type of exactly 40 letters is kept"
check test "$(sed -n 2p "$work/p-d-type40/err" | cut -d' ' -f3)" = "error_type=$(printf 'a%.0s' $(seq 40))"
# R1 (message line): a 4xx status with a body {"error":{"message":<string>}} adds exactly ONE line `persona-uat-provider-message: <m>` directly after the detail line and before the provider's own line;
# m is the message with each run of whitespace made one space and the ends stripped, every character outside printable ASCII made `?`, then cut to 200 characters
mbody() { printf '{"type":"error","error":{"type":"invalid_request_error","message":%s}}' "$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$1")"; }
nmsg() { grep -c '^persona-uat-provider-message: ' "$work/$1/err" || true; }
for rz in BadRequestError:400 NotFoundError:404 RateLimitError:429; do
  nm="p-msg-${rz%%:*}"
  rawl "$nm" "$rz" SDK_REQ_ID=req_abc "SDK_BODY=$(mbody 'prompt is too long: 250000 tokens > 200000 maximum')"
  CASE="provider (R1): ${rz%%:*} (status ${rz#*:}) with an error body message writes reason, detail, 'persona-uat-provider-message: <message>', then its own line, in that order, exit 1 and nothing on stdout"
  check test "$rc" -eq 1 -a ! -s "$work/$nm/out"
  check test "$(sed -n 1p "$work/$nm/err")" = "persona-uat-provider-reason: ${rz%%:*} HTTP ${rz#*:}"
  check test "$(sed -n 2p "$work/$nm/err" | cut -c1-29)" = "persona-uat-provider-detail: "
  check test "$(sed -n 3p "$work/$nm/err")" = "persona-uat-provider-message: prompt is too long: 250000 tokens > 200000 maximum"
  check test "$(sed -n 4p "$work/$nm/err" | cut -c1-21)" = "persona-uat-provider:"
  check test "$(nmsg "$nm")" -eq 1
done
for n in 199 200 201 400; do
  rawl p-msg-len BadRequestError:400 "SDK_BODY=$(mbody "$(printf 'a%.0s' $(seq "$n"))")"
  CASE="provider (R1): a message of $n characters is written whole up to 200 and cut at 200 beyond, on one line"
  check test "$(sed -n 3p "$work/p-msg-len/err")" = "persona-uat-provider-message: $(printf 'a%.0s' $(seq $((n > 200 ? 200 : n))))"
  check test "$(nmsg p-msg-len)" -eq 1
done
rawl p-msg-ws BadRequestError:400 "SDK_BODY=$(mbody "$(printf '  first line\n\nsecond\t\tline   third \r\n ')")"
CASE="provider (R1): runs of whitespace (newlines, tabs, spaces) in the message become one space and the ends are stripped, so the message is one line"
check test "$(sed -n 3p "$work/p-msg-ws/err")" = "persona-uat-provider-message: first line second line third"
check test "$(nmsg p-msg-ws)" -eq 1
rawl p-msg-wscut BadRequestError:400 "SDK_BODY=$(mbody "$(printf 'a%.0s' $(seq 198))   $(printf 'b%.0s' $(seq 10))")"
CASE="provider (R1): whitespace is collapsed before the cut at 200 (198 a, a run of spaces, then b gives 198 a, one space, one b)"
check test "$(sed -n 3p "$work/p-msg-wscut/err")" = "persona-uat-provider-message: $(printf 'a%.0s' $(seq 198)) b"
rawl p-msg-uni BadRequestError:400 "SDK_BODY=$(mbody "$(printf 'caf\xc3\xa9 \xe2\x82\xac100 a\x07b \xf0\x9f\x98\x80')")"
CASE="provider (R1): each character outside printable ASCII (accent, euro sign, control character, emoji) becomes one '?'"
check test "$(sed -n 3p "$work/p-msg-uni/err")" = "persona-uat-provider-message: caf? ?100 a?b ?"
for mb in '{"error":{"type":"x"}}' '{"error":{"message":5}}' '{"error":{"message":null}}' '{"error":{"message":["a"]}}' '{"error":{"message":"   "}}' '{"error":{"message":" \n\t "}}' '{"error":{"message":""}}' '{"error":"text"}' '{"message":"top level"}' '[1,2]'; do
  rawl p-msg-none BadRequestError:400 "SDK_BODY=$mb"
  CASE="provider (R1): a 400 whose body is not {error:{message:<non-blank string>}} writes no message line (body '$(printf %.30s "$mb")')"
  check test "$(nmsg p-msg-none)" -eq 0
  check test "$(sed -n 3p "$work/p-msg-none/err" | cut -c1-21)" = "persona-uat-provider:"
done
for rz in InternalServerError:500 InternalServerError:503 OverloadedError:529; do
  rawl p-msg-5xx "$rz" "SDK_BODY=$(mbody 'SECRET-BODY-MESSAGE')"
  CASE="provider (R1): ${rz%%:*} (status ${rz#*:}) writes no message line and never the body's message"
  check test "$(nmsg p-msg-5xx)" -eq 0 -a "$(grep -c 'SECRET-BODY-MESSAGE' "$work/p-msg-5xx/err")" -eq 0
done
rawl p-msg-nostatus APIConnectionError:none "SDK_BODY=$(mbody 'SECRET-BODY-MESSAGE')"
CASE="provider (R1): an error without an integer status writes no message line"
check test "$(nmsg p-msg-nostatus)" -eq 0 -a "$(grep -c 'SECRET-BODY-MESSAGE' "$work/p-msg-nostatus/err")" -eq 0
rawl p-msg-wie WorkloadIdentityError:401 SDK_ERR=invalid_grant SDK_ERR_DESC=jti_reused SDK_REQ_ID=req_abc "SDK_BODY=$(mbody 'SECRET-BODY-MESSAGE')"
CASE="provider (R1): a WorkloadIdentityError writes no message line even with a body message"
check test "$(nmsg p-msg-wie)" -eq 0 -a "$(grep -c 'SECRET-BODY-MESSAGE' "$work/p-msg-wie/err")" -eq 0
check test "$(sed -n 2p "$work/p-msg-wie/err")" = "persona-uat-provider-detail: invalid_grant jti_reused req_abc"
# the message line holds the body's message only: no request content, no key, nothing of the exception's own text
mkdir -p "$work/p-msg-content"; : >"$work/p-msg-content/sdk.log"; rc=0
env PERSONA_UAT_RETRY_PAUSE=0 SDK_RAISE=BadRequestError:400 "SDK_BODY=$(mbody 'bad thing')" SDK_TEXT=x SDK_LOG="$work/p-msg-content/sdk.log" PYTHONPATH="$work/sdk" ANTHROPIC_API_KEY=SECRET-MODEL-KEY \
  python3 "$provider" <<<'{"model":"M","system":"SYSMARK-12","messages":[{"role":"user","content":"USERMARK-1234"}]}' >"$work/p-msg-content/out" 2>"$work/p-msg-content/err" || rc=$?
CASE="provider (R1): the message line holds the body's message only, and no request content, key or exception text is anywhere on stderr"
check test "$rc" -eq 1 -a "$(sed -n 3p "$work/p-msg-content/err")" = "persona-uat-provider-message: bad thing"
check test "$(sed -n 1,3p "$work/p-msg-content/err" | grep -c 'SYSMARK\|USERMARK\|SECRET-MODEL-KEY\|sk-abcdefghijklmnop\|Bearer abc')" -eq 0
check test "$(grep -c 'SYSMARK\|USERMARK\|SECRET-MODEL-KEY' "$work/p-msg-content/err")" -eq 0
# the content of the system prompt and the messages never reaches the detail line (only counts)
mkdir -p "$work/p-dcontent"; : >"$work/p-dcontent/sdk.log"; rc=0
PERSONA_UAT_RETRY_PAUSE=0 SDK_RAISE=InternalServerError:500 SDK_TEXT=x SDK_LOG="$work/p-dcontent/sdk.log" PYTHONPATH="$work/sdk" ANTHROPIC_API_KEY=SECRET-MODEL-KEY \
  python3 "$provider" <<<'{"model":"M","system":"SYSMARK-12","messages":[{"role":"user","content":"USERMARK-1234"},{"role":"assistant","content":"ASSTMARK-5"}]}' >"$work/p-dcontent/out" 2>"$work/p-dcontent/err" || rc=$?
cp "$work/p-dcontent/err" "$work/p-dcontent/err.raw"; grep -v '^persona-uat-provider-attempt: ' "$work/p-dcontent/err.raw" >"$work/p-dcontent/err" || true
CASE="provider (AC1): the detail line counts messages and the characters of system plus all contents (2 messages, 10 + 13 + 10 = 33) and holds none of that content anywhere on stderr"
check test "$rc" -eq 1
check test "$(sed -n 2p "$work/p-dcontent/err" | sed 's/ max_tokens=[0-9]*$/ max_tokens=N/')" = "persona-uat-provider-detail: request_id=none error_type=none messages=2 chars=33 max_tokens=N"
check test "$(grep -c 'SYSMARK\|USERMARK\|ASSTMARK' "$work/p-dcontent/err.raw")" -eq 0
# a failure before any request was sent (client construction refused): messages=0 chars=0
CASE="provider (AC1): a failure while building the client (before any request was sent) writes the detail line with messages=0 chars=0, and no content"
check test "$(sed -n 1p "$work/p-stale/err")" = "persona-uat-provider-reason: RuntimeError HTTP none"
check test "$(sed -n 2p "$work/p-stale/err" | sed 's/ max_tokens=[0-9]*$/ max_tokens=N/')" = "persona-uat-provider-detail: request_id=none error_type=none messages=0 chars=0 max_tokens=N"
check test "$(grep -c '^persona-uat-provider-detail: ' "$work/p-stale/err")" -eq 1
# the agent keeps the provider's marker line in its own failure line, which is where the driver reads it
agent provmarker '[{"exit":1,"stderr":"persona-uat-provider-reason: RateLimitError HTTP 429\npersona-uat-provider: RateLimitError: rejected"}]'
CASE="a failing provider's reason marker line is in the agent's stderr whole (the driver finds it there), with nothing on stdout and a non-zero exit"
check python3 - "$work/provmarker" "$rc" <<'PY'
import sys
d, rc = sys.argv[1], sys.argv[2]
e = open(d + "/err.txt").read()
assert rc != "0" and open(d + "/out.json").read() == ""
assert any(l.startswith("persona-uat-agent: the provider failed (exit 1): persona-uat-provider-reason: RateLimitError HTTP 429") for l in e.splitlines()), e
PY
# the provider's own reason reaches the agent's stderr (the driver keeps that in the encrypted transcript only), scrubbed and clipped; the stdout stays empty
MODEL=OWNER-MODEL-R agent provreason '[{"exit":1,"stderr":"persona-uat-provider: APIStatusError: model OWNER-MODEL-R refused key=ghp_abcdefghij0123456789ABCDEF"}]'
CASE="a failing provider's stderr is in the agent's failure text (scrubbed of the model name and a token) and nothing is on stdout"
check python3 - "$work/provreason" "$rc" <<'PY'
import sys
d, rc = sys.argv[1], sys.argv[2]
e = open(d + "/err.txt").read()
assert rc != "0" and open(d + "/out.json").read() == ""
assert "the provider failed (exit 1): persona-uat-provider: APIStatusError: model [scrubbed] refused" in e, e
assert "OWNER-MODEL-R" not in e and "ghp_abcdefghij" not in e, e
PY
# a detail line with a token-shaped value, in a failing provider's stderr: the agent keeps the line and scrubs the token
agent provdetail '[{"exit":1,"stderr":"persona-uat-provider-reason: WorkloadIdentityError HTTP 401\npersona-uat-provider-detail: invalid_grant key=ghp_abcdefghij0123456789ABCDEF req_abc\npersona-uat-provider: WorkloadIdentityError: refused"}]'
CASE="a failing provider's detail line is in the agent's stderr with a token-shaped value scrubbed, and the token is nowhere in it"
check python3 - "$work/provdetail" "$rc" <<'PY'
import sys
d, rc = sys.argv[1], sys.argv[2]
e = open(d + "/err.txt").read()
assert rc != "0" and open(d + "/out.json").read() == ""
assert "persona-uat-provider-detail: invalid_grant key=[scrubbed] req_abc" in e, e
assert "ghp_abcdefghij" not in e, e
PY
agent provlong "[{\"exit\":1,\"stderr\":\"$(printf 'x%.0s' $(seq 9000))\"}]"
CASE="a long provider stderr is clipped to a few KB in the failure text"
check python3 - "$work/provlong" <<'PY'
import sys
e = open(sys.argv[1] + "/err.txt").read()
assert "[truncated: " in e and len(e) < 6000, len(e)
PY
# the model is shown its earlier turns in the protocol's own form ({"action": ...}): a {"type": ...} turn invites a reply the provider cannot parse
agent replay '[{"usage":{"tokens":10},"action":{"type":"shell","command":"echo hi"}},{"usage":{"tokens":10},"action":{"type":"shell","tool":"docker","args":["ps"]}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
CASE="the replayed assistant turns use the protocol's {action: ...} form, and the provider accepts each as it stands"
check python3 - "$work/replay" "$provider" <<'PY'
import json, sys
d, prov = sys.argv[1:]
m = [json.loads(l)["req"]["messages"] for l in open(d + "/fp.log")][2]
assert [x["role"] for x in m] == ["user", "assistant", "user", "assistant", "user"], m
assert json.loads(m[1]["content"]) == {"action": "shell", "command": "echo hi"}, m[1]
assert json.loads(m[3]["content"]) == {"action": "shell", "tool": "docker", "args": ["ps"]}, m[3]
ns = {}
exec(open(prov).read().split("def main")[0], ns)
assert ns["parse_action"](m[1]["content"]) == {"type": "shell", "command": "echo hi"}
PY

# --- one corrective call when a reply holds no JSON action (R1-R5) ----------------------------------------------
ACT='{"action":"shell","command":"ls"}'
cr_texts() { python3 -c 'import json,sys; print(json.dumps([sys.argv[1], sys.argv[2]]))' "$1" "$2"; }
creates() { python3 - "$work/$1/sdk.log" "$2" <<'PY'
import json, sys
c = [json.loads(l)["create"] for l in open(sys.argv[1]) if '"create"' in l]
exec(sys.argv[2])
PY
}
SDK_TEXTS="$(cr_texts 'let me think about it' "$ACT")" SDK_IN=7 SDK_OUT=3 provm cr-prose "$R1"
CASE="corrective call: a prose-only reply gets exactly ONE more call, whose answer is the action, with the tokens of BOTH calls (2 x (7 + 3) = 20), exit 0, nothing on stderr"
check test "$rc" -eq 0 -a "$(grep -c '"create"' "$work/cr-prose/sdk.log")" -eq 2 -a ! -s "$work/cr-prose/err"
check python3 - "$work/cr-prose/out" <<'PY'
import json, sys
assert json.loads(open(sys.argv[1]).read()) == {"usage": {"tokens": 20}, "action": {"type": "shell", "command": "ls"}}
PY
CASE="corrective call: the second call has the same model and system, the request's messages, then the reply as an assistant turn, then a user turn asking for the JSON action only"
check creates cr-prose '
a, b = c
assert a["model"] == b["model"] == "MODEL-ONE" and a["system"] == b["system"] == "sys one", c
assert b["messages"][:1] == [{"role": "user", "content": "first"}] and len(b["messages"]) == 3, b["messages"]
assert b["messages"][1] == {"role": "assistant", "content": "let me think about it"}, b["messages"]
u = b["messages"][2]
assert u["role"] == "user" and isinstance(u["content"], str) and "JSON" in u["content"], u
assert len(a["messages"]) == 1
'
SDK_TEXTS="$(cr_texts 'no action here' 'still prose')" provm cr-twice "$R1"$'\n'"$R2"
CASE="corrective call: a second reply with no action fails closed (exit 1, nothing on stdout, the reason with the shape suffix of the second reply) and there is NO third call, no second request served"
check test "$rc" -eq 1 -a ! -s "$work/cr-twice/out" -a "$(grep -c '"create"' "$work/cr-twice/sdk.log")" -eq 2
check grep -qx 'persona-uat-provider: the reply holds no JSON action (stop_reason=end_turn; blocks=text; text_len=11)' "$work/cr-twice/err"
SDK_TEXTS="$(cr_texts '{"action":"shell"}' "$ACT")" provm cr-malformed "$R1"
CASE="corrective call: a malformed action (present but invalid) is NOT corrected: fails closed at once, ONE call, nothing on stdout"
check test "$rc" -eq 1 -a ! -s "$work/cr-malformed/out" -a "$(grep -c '"create"' "$work/cr-malformed/sdk.log")" -eq 1
SDK_BLOCKS=thinking SDK_TEXTS="$(cr_texts 'only prose after thinking' "$ACT")" SDK_IN=7 SDK_OUT=3 provm cr-think "$R1"
CASE="corrective call: a reply of a thinking block then a text block without an action is corrected once; the answer is the action from the second reply, tokens summed (20)"
check test "$rc" -eq 0 -a "$(grep -c '"create"' "$work/cr-think/sdk.log")" -eq 2
check python3 - "$work/cr-think/out" <<'PY'
import json, sys
assert json.loads(open(sys.argv[1]).read()) == {"usage": {"tokens": 20}, "action": {"type": "shell", "command": "ls"}}
PY
CASE="corrective call: the assistant turn replayed holds the reply's TEXT (never the thinking block)"
check creates cr-think '
m = c[1]["messages"]
assert m[1] == {"role": "assistant", "content": "only prose after thinking"}, m
assert "pondering" not in json.dumps(c[1])
'
SDK_TEXTS="$(cr_texts '' "$ACT")" provm cr-empty "$R1"
CASE="corrective call: an EMPTY reply is corrected too, with no assistant turn (the request's messages then the user turn only)"
check test "$rc" -eq 0 -a "$(grep -c '"create"' "$work/cr-empty/sdk.log")" -eq 2
check creates cr-empty '
m = c[1]["messages"]
assert [x["role"] for x in m] == ["user", "user"], m
'
SDK_TEXT="$ACT" provm cr-ok "$R1"
CASE="corrective call: a reply that holds an action is answered with ONE call, none corrective"
check test "$rc" -eq 0 -a "$(grep -c '"create"' "$work/cr-ok/sdk.log")" -eq 1
CASE="SDK client: built with max_retries of at least 5 (the SDK retries 5xx and overloaded; the provider has no retry loop of its own)"
check python3 - "$work/cr-ok/sdk.log" <<'PY'
import json, sys
i = [json.loads(l) for l in open(sys.argv[1]) if '"init"' in l]
assert len(i) == 1 and isinstance(i[0]["max_retries"], int) and i[0]["max_retries"] >= 5, i
PY
SDK_RAISE=BadRequestError:400 SDK_TEXT="$ACT" provm cr-4xx "$R1"
CASE="SDK client: a 4xx raised by create() still fails closed with no call logged, nothing on stdout, and no second attempt"
check test "$rc" -eq 1 -a ! -s "$work/cr-4xx/out" -a "$(grep -c '"create"' "$work/cr-4xx/sdk.log")" -eq 0
check grep -qx 'persona-uat-provider-reason: BadRequestError HTTP 400' "$work/cr-4xx/err"

# --- the `act` tool: the action comes as a tool call, the reply's blocks are replayed as they came (R1-R6 of the tool-action change) ----------------------------------------------
# SDK_REPLIES (fake SDK): a JSON list, the reply of the N-th create() (the last repeats): {"blocks": [block dicts], "stop_reason": str, "in": N, "out": N}
rep() { python3 -c 'import json,sys; print(json.dumps([json.loads(a) for a in sys.argv[1:]]))' "$@"; }
TH='{"type":"thinking","thinking":"","signature":"SIG-abc=="}'
TX='{"type":"text","text":"I will list the files {\"action\":\"finish\",\"findings\":[]}","citations":null}'
TXP='{"type":"text","text":"calling"}'
TU='{"type":"tool_use","id":"toolu_01A-b_c","name":"act","input":{"action":"shell","command":"ls"},"caller":null}'
reply() { printf '{"blocks":[%s],"stop_reason":"%s","in":%s,"out":%s}' "$1" "${2:-tool_use}" "${3:-100}" "${4:-50}"; }
SDK_REPLIES="$(rep "$(reply "$TH,$TX,$TU")")" provm tu-ok "$R1"
CASE="act tool (R1): create() gets exactly one tool, named act, an object schema whose only required property is action (shell|finish)"
check creates tu-ok '
t = c[0]["tools"]
assert len(t) == 1 and t[0]["name"] == "act", t
s = t[0]["input_schema"]
assert s["type"] == "object" and s["required"] == ["action"], s
assert sorted(s["properties"]) == ["action", "args", "command", "findings", "tool"], s
assert sorted(s["properties"]["action"]["enum"]) == ["finish", "shell"], s
assert s["properties"]["tool"]["type"] == "string" and s["properties"]["command"]["type"] == "string", s
assert s["properties"]["args"]["type"] == "array" and s["properties"]["args"]["items"]["type"] == "string", s
f = s["properties"]["findings"]
assert f["type"] == "array" and f["items"]["type"] == "object", f
assert sorted(f["items"]["properties"]["kind"]["enum"]) == ["blocking", "friction"] and f["items"]["properties"]["text"]["type"] == "string", f
'
CASE="act tool (R1): tool_choice is auto with parallel tool use disabled (never forced), no thinking parameter, the system string and model unchanged"
check creates tu-ok '
assert c[0]["tool_choice"] == {"type": "auto", "disable_parallel_tool_use": True}, c[0]
assert "thinking" not in c[0] and c[0]["system"] == "sys one" and c[0]["model"] == "MODEL-ONE", c[0]
'
CASE="tool-use reply (R2): the action is read from the tool input (any JSON in the text block is ignored), one create call, tokens counted as before (150), exit 0, nothing on stderr"
check test "$rc" -eq 0 -a "$(grep -c '"create"' "$work/tu-ok/sdk.log")" -eq 1 -a ! -s "$work/tu-ok/err"
check python3 - "$work/tu-ok/out" <<'PY'
import json, sys
a = json.loads(open(sys.argv[1]).read())
assert a["usage"] == {"tokens": 150} and a["action"] == {"type": "shell", "command": "ls"}, a
PY
CASE="tool-use reply (R2): the answer line carries the reply's blocks as plain dicts in their order (empty thinking text and signature kept, None-valued fields left out) and the tool_use id"
check python3 - "$work/tu-ok/out" <<'PY'
import json, sys
a = json.loads(open(sys.argv[1]).read())
assert a["assistant"] == [{"type": "thinking", "thinking": "", "signature": "SIG-abc=="},
    {"type": "text", "text": "I will list the files {\"action\":\"finish\",\"findings\":[]}"},
    {"type": "tool_use", "id": "toolu_01A-b_c", "name": "act", "input": {"action": "shell", "command": "ls"}}], a
assert a["tool_use_id"] == "toolu_01A-b_c" and sorted(a) == ["action", "assistant", "tool_use_id", "usage"], a
PY
SDK_REPLIES="$(rep "$(reply "$(printf '{"type":"tool_use","id":"toolu_2","name":"act","input":{"action":"finish","findings":[{"kind":"friction","text":"slow"}]}}')")" "$(reply "$(printf '{"type":"tool_use","id":"toolu_3","name":"act","input":{"action":"shell","tool":"cosign","args":["version"]}}')")")" provm tu-two "$R1"$'\n'"$R3"
CASE="tool-use reply (R2): finish and tool-shell inputs are validated and normalised as a text action is, one answer line per request"
check python3 - "$work/tu-two/out" <<'PY'
import json, sys
r = [json.loads(l) for l in open(sys.argv[1])]
assert r[0]["action"] == {"type": "finish", "findings": [{"kind": "friction", "text": "slow"}]} and r[0]["tool_use_id"] == "toolu_2", r
assert r[1]["action"] == {"type": "shell", "tool": "cosign", "args": ["version"]} and r[1]["tool_use_id"] == "toolu_3", r
PY
SDK_REPLIES="$(rep "$(reply "$TU" max_tokens)")" provm tu-trunc "$R1"
CASE="tool-use reply (R2): a tool_use block of a reply cut off at max_tokens is NOT an action: it gets the one corrective call, and a second such reply fails closed with the shape line"
check test "$rc" -eq 1 -a ! -s "$work/tu-trunc/out" -a "$(grep -c '"create"' "$work/tu-trunc/sdk.log")" -eq 2
check grep -q '^persona-uat-provider: the reply holds no JSON action (stop_reason=max_tokens; blocks=tool_use' "$work/tu-trunc/err"
SDK_REPLIES="$(rep "$(reply "$TU" max_tokens)" "$(reply '{"type":"tool_use","id":"toolu_9","name":"act","input":{"action":"finish","findings":[]}}')")" provm tu-trunc-ok "$R1"
CASE="tool-use reply (R2): after a truncated tool call, the corrective reply's tool call is the answer (tokens of both calls, 300)"
check python3 - "$work/tu-trunc-ok/out" "$rc" <<'PY'
import json, sys
a = json.loads(open(sys.argv[1]).read())
assert sys.argv[2] == "0" and a["usage"] == {"tokens": 300} and a["action"] == {"type": "finish", "findings": []} and a["tool_use_id"] == "toolu_9", a
PY
for bad in 'othername|{"type":"tool_use","id":"t1","name":"other","input":{"action":"shell","command":"ls"}}|persona-uat-provider: ' \
           'nocmd|{"type":"tool_use","id":"t1","name":"act","input":{"action":"shell"}}|persona-uat-provider: a shell action needs a non-empty command and no args' \
           'badaction|{"type":"tool_use","id":"t1","name":"act","input":{"action":"dance"}}|persona-uat-provider: unknown action' \
           'badfinding|{"type":"tool_use","id":"t1","name":"act","input":{"action":"finish","findings":[{"kind":"x","text":"y"}]}}|persona-uat-provider: a finding is not exactly {kind: blocking|friction, text: non-empty string}'; do
  IFS='|' read -r nm blk want <<<"$bad"
  one="$(reply "$TXP,$blk")"      # an invalid act input is corrected twice (see below): the model repeats the same call, and the third fails closed
  SDK_REPLIES="$(rep "$one" "$one" "$one")" provm "tu-bad-$nm" "$R1"
  CASE="tool-use reply (R2): a bad tool call ($nm) fails closed like a bad text action: exit 1, nothing on stdout, stderr starts '$want'"
  check test "$rc" -eq 1 -a ! -s "$work/tu-bad-$nm/out"
  check grep -q "^$(printf '%s' "$want" | sed 's/[][\.*^$|]/\\&/g')" "$work/tu-bad-$nm/err"
done
CASE="tool-use reply (R2): a tool call with a non-act name is never corrected (ONE create call); an invalid input is corrected twice, so the third repeat fails (THREE create calls)"
check test "$(grep -c '"create"' "$work/tu-bad-nocmd/sdk.log")" -eq 3 -a "$(grep -c '"create"' "$work/tu-bad-othername/sdk.log")" -eq 1
# act-call correction (R1-R3, R5, R6): a tool call whose input fails the action check is answered with an is_error tool_result, at most twice per request line
BADC='{"type":"tool_use","id":"toolu_bad1","name":"act","input":{"action":"shell","tool":"cosign","command":"cosign version"},"caller":null}'
BADC2='{"type":"tool_use","id":"toolu_bad2","name":"act","input":{"action":"shell","tool":"cosign","command":"cosign version"}}'
BADC3='{"type":"tool_use","id":"toolu_bad3","name":"act","input":{"action":"shell","tool":"cosign","command":"cosign version"}}'
GOODC='{"type":"tool_use","id":"toolu_good","name":"act","input":{"action":"shell","tool":"cosign","args":["version"]}}'
NOARGS='a tool action needs args (a list of strings) and no command'
SDK_REPLIES="$(rep "$(reply "$TH,$TXP,$BADC" tool_use 100 50)" "$(reply "$GOODC" tool_use 10 5)")" provm ac-one "$R1"
CASE="act correction (R1): a malformed act call (tool with command, not args) is not fatal: exit 0, TWO create calls, nothing on stderr"
check test "$rc" -eq 0 -a "$(grep -c '"create"' "$work/ac-one/sdk.log")" -eq 2 -a ! -s "$work/ac-one/err"
CASE="act correction (R1): the second call's messages are the request's, then the model's own turn (the reply's blocks as dicts), then a user tool_result with is_error true and the fixed reason for that tool_use id"
check creates ac-one '
m = c[1]["messages"]
assert m[:1] == c[0]["messages"] and len(m) == 3, m
assert m[1] == {"role": "assistant", "content": [{"type": "thinking", "thinking": "", "signature": "SIG-abc=="}, {"type": "text", "text": "calling"},
    {"type": "tool_use", "id": "toolu_bad1", "name": "act", "input": {"action": "shell", "tool": "cosign", "command": "cosign version"}}]}, m[1]
u = m[2]
assert u["role"] == "user" and isinstance(u["content"], list) and len(u["content"]) == 1, u
b = u["content"][0]
assert b["type"] == "tool_result" and b["tool_use_id"] == "toolu_bad1" and b["is_error"] is True, b
assert "a tool action needs args (a list of strings) and no command" in json.dumps(b["content"]), b
assert "tool_use_id" not in u, u
assert [t["name"] for t in c[1]["tools"]] == ["act"] and c[1]["tool_choice"] == {"type": "auto", "disable_parallel_tool_use": True}, c[1]
'
CASE="act correction (R2): one answer line with the GOOD action, the good call's blocks and tool_use_id, and tokens summed over both calls (150 + 15 = 165)"
check python3 - "$work/ac-one/out" <<'PY'
import json, sys
t = open(sys.argv[1]).read()
assert t.endswith("\n") and t.count("\n") == 1, t
a = json.loads(t)
assert a["action"] == {"type": "shell", "tool": "cosign", "args": ["version"]} and a["usage"] == {"tokens": 165}, a
assert a["tool_use_id"] == "toolu_good" and a["assistant"] == [{"type": "tool_use", "id": "toolu_good", "name": "act", "input": {"action": "shell", "tool": "cosign", "args": ["version"]}}], a
assert sorted(a) == ["action", "assistant", "tool_use_id", "usage"], a
PY
CASE="act correction (R6): neither stdout nor stderr of the corrected run holds the text of the model's reply"
check test -s "$work/ac-one/out"
check none_match 'calling' "$work/ac-one/err" "$work/ac-one/out"
SDK_REPLIES="$(rep "$(reply "$BADC" tool_use 10 5)" "$(reply "$BADC2" tool_use 10 5)" "$(reply "$GOODC" tool_use 10 5)")" provm ac-two "$R1"
CASE="act correction (R2): two malformed calls then a good one pass: exit 0, three create calls, one answer line with the good action and id, tokens of all three calls (45)"
check test "$rc" -eq 0 -a "$(grep -c '"create"' "$work/ac-two/sdk.log")" -eq 3 -a "$(wc -l <"$work/ac-two/out" | tr -d ' ')" -eq 1 -a ! -s "$work/ac-two/err"
check python3 - "$work/ac-two/out" <<'PY'
import json, sys
a = json.loads(open(sys.argv[1]).read())
assert a["usage"] == {"tokens": 45} and a["tool_use_id"] == "toolu_good" and a["action"] == {"type": "shell", "tool": "cosign", "args": ["version"]}, a
PY
CASE="act correction (R1): the third call's messages hold both corrections in order (request, turn 1, error 1, turn 2, error 2), each error naming its own tool_use id"
check creates ac-two '
m = c[2]["messages"]
assert len(m) == 5 and m[:3] == c[1]["messages"], m
assert m[3]["role"] == "assistant" and m[3]["content"][0]["id"] == "toolu_bad2", m[3]
b = m[4]["content"][0]
assert m[4]["role"] == "user" and b["type"] == "tool_result" and b["tool_use_id"] == "toolu_bad2" and b["is_error"] is True, m[4]
assert "a tool action needs args (a list of strings) and no command" in json.dumps(b["content"]), b
'
SDK_REPLIES="$(rep "$(reply "$TH,$TXP,$BADC" tool_use 10 5)" "$(reply "$BADC2" tool_use 10 5)" "$(reply "$BADC3" tool_use 10 5)" "$(reply "$GOODC" tool_use 10 5)")" provm ac-three "$R1"
CASE="act correction (R3): a third malformed call in one turn fails as today: exit 1, nothing on stdout, exactly THREE create calls (the good fourth reply is never fetched)"
check test "$rc" -eq 1 -a ! -s "$work/ac-three/out" -a "$(grep -c '"create"' "$work/ac-three/sdk.log")" -eq 3
CASE="act correction (R3): stderr is the one line 'persona-uat-provider: <reason of the third malformed call>', with no reply text"
check test "$(cat "$work/ac-three/err")" = "persona-uat-provider: $NOARGS"
SDK_REPLIES="$(rep "$(reply "$BADC" tool_use 10 5)" "$(reply "$GOODC" tool_use 10 5)")" provm ac-line2 "$R1"$'\n'"$R3"
CASE="act correction (R3): the limit is per request line: each of two request lines gets its own corrections (two answer lines, 3 create calls in all for a bad+good, then the second line's own calls)"
check test "$rc" -eq 0 -a "$(wc -l <"$work/ac-line2/out" | tr -d ' ')" -eq 2
for bad in 'noargs-shell|{"action":"shell"}|a shell action needs a non-empty command and no args' \
           'nofind|{"action":"finish"}|' \
           'unknown|{"action":"dance"}|unknown action' \
           'badfinding|{"action":"finish","findings":[{"kind":"x","text":"y"}]}|a finding is not exactly {kind: blocking|friction, text: non-empty string}' \
           'notobj|"shell"|'; do
  IFS='|' read -r nm inp want <<<"$bad"
  blk="{\"type\":\"tool_use\",\"id\":\"toolu_x\",\"name\":\"act\",\"input\":$inp}"
  SDK_REPLIES="$(rep "$(reply "$blk" tool_use 10 5)" "$(reply "$GOODC" tool_use 10 5)")" provm "ac-kind-$nm" "$R1"
  CASE="act correction (R1): a malformed act call of kind '$nm' is answered with an is_error tool_result (exit 0, two calls, the good action is the answer)"
  check test "$rc" -eq 0 -a "$(grep -c '"create"' "$work/ac-kind-$nm/sdk.log")" -eq 2
  check creates "ac-kind-$nm" '
b = c[1]["messages"][-1]["content"][0]
assert b["type"] == "tool_result" and b["tool_use_id"] == "toolu_x" and b["is_error"] is True and b["content"], b
'
done
CASE="act correction (R4): the text-fallback path is unchanged: a reply with no tool call still gets the one corrective call and a second prose reply fails with the shape line (2 calls)"
SDK_REPLIES="$(rep "$(reply "$TXP" end_turn)")" provm ac-text "$R1"
check test "$rc" -eq 1 -a ! -s "$work/ac-text/out" -a "$(grep -c '"create"' "$work/ac-text/sdk.log")" -eq 2
check grep -q '^persona-uat-provider: the reply holds no JSON action' "$work/ac-text/err"
CASE="act schema (R5): the input_schema sent to the SDK is exact, down to required and additionalProperties false at top level and in a finding"
check creates ac-one '
s = c[0]["tools"][0]["input_schema"]
want = {"type": "object",
  "properties": {"action": {"type": "string", "enum": ["shell", "finish"]}, "tool": {"type": "string"}, "command": {"type": "string"},
                 "args": {"type": "array", "items": {"type": "string"}},
                 "findings": {"type": "array", "items": {"type": "object", "properties": {"kind": {"type": "string", "enum": ["blocking", "friction"]}, "text": {"type": "string"}},
                                                         "required": ["kind", "text"], "additionalProperties": False}}},
  "required": ["action"], "additionalProperties": False}
def strip(x):      # descriptions are free text; everything else is exact
    if isinstance(x, dict): return {k: strip(v) for k, v in x.items() if k != "description"}
    if isinstance(x, list): return [strip(v) for v in x]
    return x
got = strip(s)
assert got["additionalProperties"] is False and got["required"] == ["action"], got
assert got["properties"]["findings"]["items"]["additionalProperties"] is False and got["properties"]["findings"]["items"]["required"] == ["kind", "text"], got
assert got == want, got
'
# R3: no tool call
SDK_TEXTS="$(cr_texts 'let me think about it' "$ACT")" provm tu-corr "$R1"
CASE="no tool call (R3): the corrective call still carries the act tool and the auto tool_choice, and its user turn tells the model to call the act tool"
check creates tu-corr '
for x in c:
    assert [t["name"] for t in x["tools"]] == ["act"] and x["tool_choice"] == {"type": "auto", "disable_parallel_tool_use": True}, x
import re
u = c[1]["messages"][-1]
assert u["role"] == "user" and re.search(r"\bact\b", u["content"]) and "tool" in u["content"].lower(), u
'
CASE="no tool call (R3): a text-JSON reply is still accepted as the fallback, with no assistant and no tool_use_id in the answer line"
check python3 - "$work/tu-corr/out" <<'PY'
import json, sys
a = json.loads(open(sys.argv[1]).read())
assert a == {"usage": {"tokens": 300}, "action": {"type": "shell", "command": "ls"}}, a
PY
SDK_REPLIES="$(rep "$(reply "$TXP" end_turn)" "$(reply "$TH,$TU")")" provm tu-corr-tool "$R1"
CASE="no tool call (R3): the corrective reply's tool call is read as an action, with its blocks and id in the answer line"
check python3 - "$work/tu-corr-tool/out" "$rc" "$work/tu-corr-tool/sdk.log" <<'PY'
import json, sys
a = json.loads(open(sys.argv[1]).read())
assert sys.argv[2] == "0" and a["tool_use_id"] == "toolu_01A-b_c" and a["assistant"][0]["signature"] == "SIG-abc==" and len(a["assistant"]) == 2, a
assert sum(1 for l in open(sys.argv[3]) if '"create"' in l) == 2
PY
# R4: replay shape
export ASSTM='{"role":"assistant","content":[{"type":"thinking","thinking":"","signature":"SIG-abc=="},{"type":"text","text":"ok"},{"type":"tool_use","id":"toolu_01A-b_c","name":"act","input":{"action":"shell","command":"ls"}}]}'
RP='{"model":"MODEL-ONE","system":"sys one","messages":[{"role":"user","content":"first"},'"$ASSTM"',{"role":"user","content":"README.md\n","tool_use_id":"toolu_01A-b_c"},{"role":"assistant","content":"plain"},{"role":"user","content":"plain user"}]}'
SDK_REPLIES="$(rep "$(reply "$TU")")" provm tu-replay "$RP"
CASE="replay (R4): an assistant message with a list of blocks reaches the SDK untouched (thinking first, signature intact), and a user message with tool_use_id becomes a tool_result block without the key"
check test "$rc" -eq 0
check creates tu-replay '
m = c[0]["messages"]
assert len(m) == 5, m
assert m[1] == json.loads(__import__("os").environ["ASSTM"]), m[1]
assert m[1]["content"][0] == {"type": "thinking", "thinking": "", "signature": "SIG-abc=="}, m[1]
assert m[2] == {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_01A-b_c", "content": "README.md\n"}]}, m[2]
assert "tool_use_id" not in m[2]
'
CASE="replay (R4): messages without these shapes are sent as before"
check creates tu-replay '
m = c[0]["messages"]
assert m[0] == {"role": "user", "content": "first"} and m[3] == {"role": "assistant", "content": "plain"} and m[4] == {"role": "user", "content": "plain user"}, m
'
SDK_RAISE=RateLimitError:429 SDK_TEXT=x provm tu-size "$RP"
CASE="replay (R4): the failure detail line counts such messages (5) without crashing, and still writes reason, detail and the provider's own line"
check test "$rc" -eq 1 -a ! -s "$work/tu-size/out" -a "$(grep -c . "$work/tu-size/err")" -eq 3
check grep -qE '^persona-uat-provider-detail: request_id=none error_type=none messages=5 chars=[0-9]+ max_tokens=[0-9]+$' "$work/tu-size/err"

# R6: a 5xx from create() is retried once after PERSONA_UAT_RETRY_PAUSE seconds; every failed attempt writes one attempt line (the id as safe_id, never a reply text or token)
ATT='persona-uat-provider-attempt: request_id=req_a-1 status=503'
SDK_RAISE=InternalServerError:503 SDK_RAISE_TIMES=1 SDK_REQ_ID=req_a-1 SDK_IN=7 SDK_OUT=3 PERSONA_UAT_RETRY_PAUSE=0 SDK_TEXT="$ACT" provm rt-once "$R1"
CASE="5xx retry (R6): a 503 then a success gives the normal answer, tokens of the successful call only (10), exit 0"
check python3 - "$work/rt-once/out" "$rc" <<'PY'
import json, sys
assert sys.argv[2] == "0" and json.loads(open(sys.argv[1]).read()) == {"usage": {"tokens": 10}, "action": {"type": "shell", "command": "ls"}}
PY
CASE="5xx retry (R6): the failed attempt writes exactly one attempt line (and nothing else on stderr); two attempts, one successful create"
check test "$(cat "$work/rt-once/err")" = "$ATT" -a "$(grep -c '"attempt"' "$work/rt-once/sdk.log")" -eq 1 -a "$(grep -c '"create"' "$work/rt-once/sdk.log")" -eq 1
SDK_RAISE=InternalServerError:500 SDK_REQ_ID=req_a-1 PERSONA_UAT_RETRY_PAUSE=0 SDK_TEXT="$ACT" provm rt-twice "$R1"$'\n'"$R3"
CASE="5xx retry (R6): a 5xx that fails again fails as today: reason, detail and own line after two attempt lines, exit 1, nothing on stdout, no second request served"
check test "$rc" -eq 1 -a ! -s "$work/rt-twice/out" -a "$(grep -c '"attempt"' "$work/rt-twice/sdk.log")" -eq 2 -a "$(grep -c . "$work/rt-twice/err")" -eq 5
check test "$(sed -n 1p "$work/rt-twice/err")" = "persona-uat-provider-attempt: request_id=req_a-1 status=500" -a "$(sed -n 2p "$work/rt-twice/err")" = "persona-uat-provider-attempt: request_id=req_a-1 status=500"
check test "$(sed -n 3p "$work/rt-twice/err")" = "persona-uat-provider-reason: InternalServerError HTTP 500" -a "$(sed -n 4p "$work/rt-twice/err" | cut -c1-31)" = "persona-uat-provider-detail: re"
check test "$(sed -n 5p "$work/rt-twice/err" | cut -c1-21)" = "persona-uat-provider:"
CASE="5xx retry (R6): no secret-looking text of the exception is printed in any attempt line"
check test "$(grep -c '^persona-uat-provider-attempt: ' "$work/rt-twice/err")" -eq 2 -a "$(grep '^persona-uat-provider-attempt: ' "$work/rt-twice/err" | grep -cE 'sk-abcdefghijklmnop|Bearer abc|SECRET')" -eq 0
for bid in 'has space' 'a.b'; do
  SDK_RAISE=InternalServerError:502 SDK_RAISE_TIMES=1 SDK_REQ_ID="$bid" PERSONA_UAT_RETRY_PAUSE=0 SDK_TEXT="$ACT" provm rt-badid "$R1"
  CASE="5xx retry (R6): an attempt line writes request_id=none for an id outside letters, digits, _ and - (id '$bid'), with the status 502"
  check test "$(cat "$work/rt-badid/err")" = "persona-uat-provider-attempt: request_id=none status=502"
done
t0=$(date +%s%N); SDK_RAISE=InternalServerError:503 SDK_RAISE_TIMES=1 PERSONA_UAT_RETRY_PAUSE=1 SDK_TEXT="$ACT" provm rt-pause "$R1"; t1=$(date +%s%N)
CASE="5xx retry (R6): the retry waits PERSONA_UAT_RETRY_PAUSE seconds (1 s here) before the second attempt"
check test $(( (t1 - t0) / 1000000 )) -ge 950 -a "$rc" -eq 0
for rz in RateLimitError:429 APIConnectionError:none WorkloadIdentityError:401 BadRequestError:400; do
  SDK_RAISE=$rz PERSONA_UAT_RETRY_PAUSE=0 SDK_TEXT="$ACT" provm "rt-no-${rz%%:*}" "$R1"
  CASE="5xx retry (R6): ${rz%%:*} (status ${rz#*:}) is NOT retried: exactly one attempt, exit 1, nothing on stdout"
  check test "$rc" -eq 1 -a ! -s "$work/rt-no-${rz%%:*}/out" -a "$(grep -c '"attempt"' "$work/rt-no-${rz%%:*}/sdk.log")" -eq 1
done
SDK_RAISE_AT=1 SDK_RAISE=InternalServerError:503 SDK_RAISE_TIMES=1 SDK_REQ_ID=req_a-1 PERSONA_UAT_RETRY_PAUSE=0 SDK_TEXTS="$(cr_texts 'let me think about it' "$ACT")" SDK_IN=7 SDK_OUT=3 provm rt-corr "$R1"
CASE="5xx retry (R6): the corrective call is retried after a 5xx too: answer is the action, tokens of the two successful calls (20), one attempt line"
check python3 - "$work/rt-corr/out" "$rc" "$work/rt-corr/err" <<'PY'
import json, sys
assert sys.argv[2] == "0" and json.loads(open(sys.argv[1]).read()) == {"usage": {"tokens": 20}, "action": {"type": "shell", "command": "ls"}}
assert open(sys.argv[3]).read() == "persona-uat-provider-attempt: request_id=req_a-1 status=503\n"
PY

# R5: the agent replays the provider's blocks and answers with the tool result
TUA='{"usage":{"tokens":10},"action":{"type":"shell","command":"echo hi"},"assistant":[{"type":"thinking","thinking":"","signature":"S1"},{"type":"tool_use","id":"toolu_AAA","name":"act","input":{"action":"shell","command":"echo hi"}}],"tool_use_id":"toolu_AAA"}'
TUB='{"usage":{"tokens":10},"action":{"type":"shell","tool":"nosuchtool","args":["x"]},"assistant":[{"type":"tool_use","id":"toolu_BBB","name":"act","input":{"action":"shell","tool":"nosuchtool","args":["x"]}}],"tool_use_id":"toolu_BBB"}'
TUC='{"usage":{"tokens":10},"action":{"type":"finish","findings":[]},"assistant":[{"type":"tool_use","id":"toolu_CCC","name":"act","input":{"action":"finish","findings":[]}}],"tool_use_id":"toolu_CCC"}'
agent tl-loop "[$TUA,$TUB,$TUC]"
CASE="agent loop (R5): an answer with assistant and tool_use_id is replayed unchanged as the next assistant message, followed by a user message with the tool result text and that tool_use_id"
check python3 - "$work/tl-loop/fp.log" <<'PY'
import json, sys
c = [json.loads(l)["req"]["messages"] for l in open(sys.argv[1])]
assert len(c) == 3, len(c)
m = c[1]
assert [x["role"] for x in m] == ["user", "assistant", "user"], m
assert m[1] == {"role": "assistant", "content": [{"type": "thinking", "thinking": "", "signature": "S1"}, {"type": "tool_use", "id": "toolu_AAA", "name": "act", "input": {"action": "shell", "command": "echo hi"}}]}, m[1]
assert m[2]["tool_use_id"] == "toolu_AAA" and isinstance(m[2]["content"], str) and "hi" in m[2]["content"], m[2]
PY
CASE="agent loop (R5): the refused-unknown-tool path replays the blocks and answers with the refusal text and the tool_use_id too"
check python3 - "$work/tl-loop/fp.log" <<'PY'
import json, sys
m = [json.loads(l)["req"]["messages"] for l in open(sys.argv[1])][2]
assert [x["role"] for x in m] == ["user", "assistant", "user", "assistant", "user"], m
assert m[3]["content"] == [{"type": "tool_use", "id": "toolu_BBB", "name": "act", "input": {"action": "shell", "tool": "nosuchtool", "args": ["x"]}}], m[3]
assert m[4]["tool_use_id"] == "toolu_BBB" and m[4]["content"].startswith("refused: unknown tool"), m[4]
assert m[2].get("tool_use_id") == "toolu_AAA"
PY
agent tl-plain '[{"usage":{"tokens":10},"action":{"type":"shell","command":"echo hi"}},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]'
CASE="agent loop (R5): an answer without assistant and tool_use_id behaves as today: the assistant content is the JSON replay string and the user message has no tool_use_id key"
check python3 - "$work/tl-plain/fp.log" <<'PY'
import json, sys
m = [json.loads(l)["req"]["messages"] for l in open(sys.argv[1])][1]
assert isinstance(m[1]["content"], str) and json.loads(m[1]["content"]) == {"action": "shell", "command": "echo hi"}, m[1]
assert sorted(m[2]) == ["content", "role"] and "hi" in m[2]["content"], m[2]
PY
BUDGET=1000 agent tl-forced "[$(printf '%s' "$TUA" | sed 's/"tokens":10/"tokens":400/g')]"
CASE="agent loop (R5): the forced final-finish call keeps the tool_use_id on its last message, with the finish instruction appended to the tool result text and asking for a finish through the act tool"
check python3 - "$work/tl-forced/fp.log" <<'PY'
import json, sys
calls = [json.loads(l)["req"]["messages"] for l in open(sys.argv[1])]
assert len(calls) == 4, len(calls)
last = calls[-1][-1]
assert last["role"] == "user" and last["tool_use_id"] == "toolu_AAA", last
t = last["content"].lower()
assert "hi" in t and "token budget" in t and "findings so far" in t and "finish" in t and "act" in t, t
assert calls[-1][-2]["content"][-1]["id"] == "toolu_AAA", calls[-1][-2]
PY
CASE="agent loop (R5): the system prompt names the act tool and no longer says to reply with a JSON object and nothing else"
check python3 - "$work/tl-loop/fp.log" <<'PY'
import json, re, sys
s = json.loads(open(sys.argv[1]).readline())["req"]["system"]
assert re.search(r"\bact\b", s) and "act tool" in s.replace("`", "") or "`act`" in s, s
assert "exactly one JSON object" not in s and "JSON object and nothing else" not in s, s
PY

# an unbounded `kubectl logs -f` never returns while the pod runs: refused without a container, the model is told how to bound it
fplan() { printf '[{"usage":{"tokens":10},"action":%s},{"usage":{"tokens":10},"action":{"type":"finish","findings":[]}}]' "$1"; }
i=0
for act in \
  '{"type":"shell","tool":"kubectl","args":["logs","-f","deploy/x"]}' \
  '{"type":"shell","tool":"kubectl","args":["logs","deploy/x","--follow"]}' \
  '{"type":"shell","tool":"kubectl","args":["logs","--follow=true","deploy/x","--kubeconfig","kubeconfig"]}' \
  '{"type":"shell","tool":"kubectl","args":["logs","-f","--tail=20","deploy/x"]}' \
  '{"type":"shell","tool":"kubectl","args":["logs","-fn","default","deploy/x"]}' \
  '{"type":"shell","command":"kubectl logs -f deploy/x --kubeconfig kubeconfig"}' \
  '{"type":"shell","command":"kubectl --kubeconfig kubeconfig logs deploy/x --follow"}' \
  '{"type":"shell","command":"echo start; kubectl logs deploy/x -f | head"}' \
  '{"type":"shell","command":"echo hi; kubectl logs --follow deploy/x"}' \
  '{"type":"shell","command":"kubectl apply -f x && kubectl logs -f deploy/x"}'; do
  i=$((i+1)); agent "follow$i" "$(fplan "$act")"
  CASE="unbounded follow $act: refused without running a container, the model is told 'refused: ' with 'kubectl logs -f' and '--tail', the action runs nothing and the persona cannot finish clean"
  check python3 - "$work/follow$i" <<'PY'
import json, sys
d = sys.argv[1]
assert open(d + "/fd.log").read() == "", "a follow reached docker"
calls = [json.loads(l) for l in open(d + "/fp.log")]
assert len(calls) == 2, len(calls)
told = calls[1]["req"]["messages"][-1]["content"]
assert told.startswith("refused: ") and "\n" not in told.strip() and "kubectl logs -f" in told and "--tail" in told, told
a = json.load(open(d + "/out.json"))
assert a["commands"] == [], a["commands"]
assert any(f["kind"] == "blocking" and "without running" in f["text"].lower() for f in a["findings"]), a
PY
done
i=0
for act in \
  '{"type":"shell","tool":"kubectl","args":["logs","--tail=50","deploy/x"]}' \
  '{"type":"shell","tool":"kubectl","args":["logs","--since=10m","deploy/x"]}' \
  '{"type":"shell","tool":"kubectl","args":["logs","deploy/x","--tail","20","--kubeconfig","kubeconfig"]}' \
  '{"type":"shell","command":"kubectl logs --tail 50 deploy/x"}' \
  '{"type":"shell","command":"timeout 10 kubectl logs -f deploy/x"}' \
  '{"type":"shell","command":"kubectl get pods -o name"}' \
  '{"type":"shell","command":"kubectl apply -f x && kubectl logs --tail=50 deploy/x"}' \
  '{"type":"shell","command":"rm -f l; kubectl logs deploy/x"}' \
  '{"type":"shell","command":"curl -fsS http://h; kubectl logs --tail=5 deploy/x"}' \
  '{"type":"shell","command":"kubectl logs --follow=false deploy/x"}'; do
  i=$((i+1)); agent "bounded$i" "$(fplan "$act")"
  CASE="bounded logs $act: NOT refused, exactly one container runs and the persona may finish clean"
  check python3 - "$work/bounded$i" <<'PY'
import json, sys
d = sys.argv[1]
rows = [json.loads(l) for l in open(d + "/fd.log")]
assert len(rows) == 1, rows
told = json.loads(open(d + "/fp.log").readlines()[1])["req"]["messages"][-1]["content"]
assert not told.startswith("refused: "), told
assert len(json.load(open(d + "/out.json"))["commands"]) == 1
PY
done

# the public failure reason, end to end: the REAL agent and provider over the fake SDK, their real stderr read by the driver's run_agent
# e2e <case> <docker or ""> <fake SDK variables...>: the driver's reason is in $work/<case>/reason, the agent's stderr in .../err
e2e() {
  local name=$1 dk=$2; shift 2; local d="$work/$name"; mkdir -p "$d/sandbox"; : >"$d/sdk.log"; : >"$d/fd.log"
  sed "s#__LOG__#$d/fd.log#" "$work/docker.tmpl" >"$d/docker"; chmod +x "$d/docker"; [ -z "$dk" ] || cp "$dk" "$d/docker"
  { echo '#!/bin/sh'; printf 'exec env'; printf ' %q' PERSONA_UAT_RETRY_PAUSE=0 "SDK_LOG=$d/sdk.log" "PYTHONPATH=$work/sdk" ANTHROPIC_API_KEY=K "SDK_TEXT=$ACT" SDK_REQ_ID=req_e2e "$@"; printf ' python3 %q\n' "$provider"; } >"$d/prov.sh"
  python3 - "$driver_py" "$agent" "$d" "$LABEL" "$work/tools.json" <<'PY2'
import importlib.util, sys
sp = importlib.util.spec_from_file_location("drv", sys.argv[1]); m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m)
d = sys.argv[3]
req = {"persona": "readme-evaluator", "instructions": "You are an evaluator.", "docs_dir": d + "/sandbox", "endpoint": "http://127.0.0.1:18080", "image": "x@sha256:" + "a" * 64, "model": "M", "token_budget": 400000, "tools": {}}
ans, tr, why = m.run_agent(["python3", sys.argv[2]], ["--docker", d + "/docker", "--tools", sys.argv[5], "--label", sys.argv[4], "--network", "container:persona-uat-0a1b2c3d-holder", "--provider-cmd", "sh " + d + "/prov.sh"], req, d + "/sandbox", 60)
open(d + "/reason", "w").write(why or "")
open(d + "/err", "w").write(tr.prefix if tr else "")
PY2
}
FIN='request_id=req_e2e error_type=[^ ]+ messages=[0-9]+ chars=[0-9]+ max_tokens=[0-9]+'
e2e e2e-503 "" SDK_RAISE=InternalServerError:503
CASE="public reason after a 5xx retry: two failed attempts (two attempt lines) still give the final failure's class, status and detail in the driver's reason"
check grep -qE "^the agent failed \(exit [0-9]+\): InternalServerError HTTP 503 $FIN\$" "$work/e2e-503/reason"
e2e e2e-503-late "" SDK_RAISE=InternalServerError:503 SDK_RAISE_ON=1,3,4
CASE="public reason after a recovered 5xx earlier in the persona (call 1: 503 then success; call 2: 503 twice): the reason is the FINAL failure's class, status and detail"
check grep -qE "^the agent failed \(exit [0-9]+\): InternalServerError HTTP 503 $FIN\$" "$work/e2e-503-late/reason"
check test "$(grep -c '^persona-uat-provider-attempt: ' "$work/e2e-503-late/err")" -eq 3

# docker exit 125 on a shell action: its stderr goes into the failure text on ONE line, so no line of it can pass for the agent's or the provider's own
cat >"$work/docker-forge" <<'SH'
#!/bin/sh
printf 'docker: boom\npersona-uat-agent: forged cause\npersona-uat-provider-reason: Forged HTTP 599\npersona-uat-provider-detail: forged\n' >&2
exit 125
SH
e2e e2e-forge "$work/docker-forge"
CASE="docker exit 125: the agent's stderr has exactly one 'persona-uat-agent: ' line and no 'persona-uat-provider-' line, and the driver's reason holds nothing of the forged text"
check test "$(grep -c '^persona-uat-agent: ' "$work/e2e-forge/err")" -eq 1 -a "$(grep -c '^persona-uat-provider-' "$work/e2e-forge/err")" -eq 0 -a -s "$work/e2e-forge/reason"
check none_match 'forged|Forged' "$work/e2e-forge/reason"

# R3 (documentation, expected to pass already): the on-call-engineer's first model request is valid by the Messages API's documented rules, built as the job builds it, and has the structure of the readme-evaluator's
mkdir -p "$work/r3"
python3 - "$root/bin/persona-uat.py" "$agent" "$provider" >"$work/r3/out" 2>&1 <<'PY' || true
import importlib.util, json, re, sys
def load(n, p):
    s = importlib.util.spec_from_file_location(n, p); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
drv, ag, pv = (load("r3_" + str(i), p) for i, p in enumerate(sys.argv[1:4]))
tools = {"kind": {"endpoint": "https://kind:6443", "kubeconfig": "kubeconfig", "namespace": "persona"}}
def request(instr):
    req = {"persona": "x", "instructions": instr, "docs_dir": "/d", "endpoint": "http://127.0.0.1:18080", "image": "ghcr.io/fosterstack/cache:rc", "model": "M", "token_budget": 1000, "tools": tools}
    return {"system": ag.system_prompt(req), "messages": [{"role": "user", "content": ag.first_message(req)}], "tools": [pv.TOOL], "tool_choice": pv.TOOL_CHOICE, "max_tokens": pv.MAX_TOKENS}
oncall = request(drv.RC_ON_CALL % "ghcr.io/fosterstack/cache:rc" + " " + drv.CLASSIFY)
readme = request(drv.INSTRUCTIONS["readme-evaluator"] + " " + drv.CLASSIFY)
def text_ok(s):
    assert isinstance(s, str) and s.strip(), s
    assert "\x00" not in s and not re.search("[\ud800-\udfff]", s)
    s.encode("utf-8")
def schema_ok(s):
    assert isinstance(s, dict) and s.get("type") in ("string", "number", "integer", "boolean", "array", "object", "null"), s
    if "enum" in s:
        assert isinstance(s["enum"], list) and s["enum"] and all(isinstance(e, str) for e in s["enum"]), s
    if s["type"] == "array" and "items" in s:
        schema_ok(s["items"])
    if s["type"] == "object":
        props = s.get("properties", {})
        assert isinstance(props, dict)
        for v in props.values():
            schema_ok(v)
        assert isinstance(s.get("required", []), list) and all(r in props for r in s.get("required", [])), s
def valid(r):
    text_ok(r["system"])
    assert len(r["messages"]) == 1 and r["messages"][0]["role"] == "user"
    text_ok(r["messages"][0]["content"])
    assert r["tools"]
    for t in r["tools"]:
        assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", t["name"]), t["name"]
        assert t["input_schema"]["type"] == "object"
        schema_ok(t["input_schema"])
    tc = r["tool_choice"]
    assert tc["type"] == "auto" and isinstance(tc["disable_parallel_tool_use"], bool), tc
    assert isinstance(r["max_tokens"], int) and not isinstance(r["max_tokens"], bool) and r["max_tokens"] > 0
valid(oncall)
print("valid")
for k in ("tools", "tool_choice", "max_tokens"):
    assert oncall[k] == readme[k], k
assert [m["role"] for m in oncall["messages"]] == [m["role"] for m in readme["messages"]]
assert set(oncall) == set(readme)
print("same-structure")
PY
CASE="on-call request (R3): the on-call-engineer's first request, built as the job builds it (RC_ON_CALL + CLASSIFY, kind tool), is valid by the Messages API rules: system and one user message are non-empty UTF-8 text, the tool name and schema are valid, tool_choice is auto, max_tokens is a positive integer"
check grep -qx valid "$work/r3/out"
CASE="on-call request (R3): it has the same tools, tool_choice, max_tokens and message roles as the readme-evaluator's request, differing only in the system and message text"
check grep -qx same-structure "$work/r3/out"

echo "persona-uat-agent: $pass passed, $failn failed"
test "$failn" -eq 0
