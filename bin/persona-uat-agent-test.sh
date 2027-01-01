#!/usr/bin/env bash
# proves: REQ-UAT-001-AC3, REQ-UAT-001-AC5
# The persona agent loop against a fake provider (scripted actions over the provider's line protocol) and a fake
# `docker` that logs each call's arguments; then the provider against a fake `anthropic` package. Cases: a request
# without token_budget is accepted; a provider that asks for more than 400 actions is not stopped by a step limit;
# --android-sdk adds exactly one read-only mount and ANDROID_HOME to every action container, else neither appears.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
agent="$root/bin/persona-uat-agent.py"
work=$(mktemp -d -t cache4-uattest.XXXXXX)
trap '[ -d "$work" ] && rm -rf -- "$work"' EXIT
hex() { printf "$1%.0s" $(seq 64); }
SHL="n/s@sha256:$(hex 4)"; GRD="n/gr@sha256:$(hex 7)"
cat >"$work/tools.json" <<JSON
{"capture": "n/n@sha256:$(hex b)", "cosign": "n/c@sha256:$(hex 5)", "gitlab-runner": "n/g@sha256:$(hex 2)",
 "gradle": "$GRD", "jenkins": "n/j@sha256:$(hex 1)", "kind": "n/k@sha256:$(hex 3)",
 "kubectl": "n/kc@sha256:$(hex 6)", "maven": "n/m@sha256:$(hex 8)", "shell": "$SHL"}
JSON
mkdir -p "$work/sdk"

# fake docker: logs each call (arguments NUL-separated, calls ended by \001) and any ANTHROPIC_ variable it got
cat >"$work/docker" <<'SH'
#!/usr/bin/env bash
{ printf '%s\0' "$@"; printf '\001'; } >>"$FAKE_DOCKER_LOG"
env | grep '^ANTHROPIC_' >>"$FAKE_DOCKER_LOG.env" || true
[ "$1" != run ] || echo docker-said-hello
SH
chmod +x "$work/docker"
# the log path cannot ride the agent's scrubbed environment: bake it into a per-case copy
mkdocker() { sed "s#\$FAKE_DOCKER_LOG#$1#" "$work/docker" >"$1.bin"; chmod +x "$1.bin"; }

# fake provider: N shell actions (alternating the shell and gradle tools), then a finish; the request count is
# kept in memory; the case's plan file gives the number of actions, "bare" (no model turn) and "fail_at"
cat >"$work/provider.py" <<'PY'
import json, os, sys
d = os.path.dirname(sys.argv[1])
plan = json.load(open(sys.argv[1]))
json.dump(sorted(k for k in os.environ if k.startswith("ANTHROPIC_")), open(d + "/provider-env", "w"))
calls = 0
for line in sys.stdin:
    json.loads(line)
    if plan["actions"] < 10:
        open(d + "/requests", "a").write(line)
    if calls == plan.get("fail_at"):
        sys.exit("provider-boom-marker")
    if calls < plan["actions"]:
        act = ({"type": "shell", "command": "echo hi"} if calls % 2 == 0
               else {"type": "shell", "tool": "gradle", "args": ["gradle", "--version"]})
    else:
        act = {"type": "finish", "findings": [{"kind": "tried", "case": 1, "text": "finished after %d" % calls}]}
    answer = {"usage": {"tokens": 1000000}, "action": act}
    if not plan.get("bare"):
        answer["assistant"] = [{"type": "tool_use", "id": "tu-%d" % calls, "name": "act", "input": act}]
        answer["tool_use_id"] = "tu-%d" % calls
    calls += 1
    print(json.dumps(answer), flush=True)
PY

# agent CASE PLAN [extra agent args]: runs the agent once; leaves rc, out, err, docker log in $work/CASE
agent() {
  local n=$1 plan=$2; shift 2; local d="$work/$n"; mkdir -p "$d/docs"
  echo "$plan" >"$d/plan.json"; : >"$d/log"; mkdocker "$d/log"
  python3 - "$d" <<'PY'
import json, sys
d = sys.argv[1]
req = {"persona": "android-developer", "instructions": "do the work", "docs_dir": d + "/docs",
       "endpoint": "http://endpoint:8080", "image": "n/i@sha256:" + "a" * 64, "model": "test-model-xyz", "tools": {}}
req.pop(json.load(open(d + "/plan.json")).get("drop"), None)
json.dump(req, open(d + "/req.json", "w"))
PY
  local rc=0
  ANTHROPIC_API_KEY=test-key ANTHROPIC_IDENTITY_TOKEN_FILE="$d/token" \
    timeout 100 python3 "$agent" --docker "$d/log.bin" --tools "$work/tools.json" \
    --label persona-uat=11111111-2222-3333-4444-555555555555 --network container:persona-uat-deadbeef-holder \
    --transcript-file "$d/transcript" \
    --provider-cmd "python3 $work/provider.py $d/plan.json" --shell-timeout 20 --provider-timeout 20 "$@" \
    <"$d/req.json" >"$d/out" 2>"$d/err" || rc=$?
  echo "$rc" >"$d/rc"
}
agent plain '{"actions": 3}'
agent many '{"actions": 450}'
agent sdk '{"actions": 4}' --android-sdk "$work/sdk"
agent bare '{"actions": 3, "bare": true}'
agent boom '{"actions": 3, "fail_at": 1}'
sed 's#@sha256:[0-9a-f]*#:latest#g' "$work/tools.json" >"$work/loose.json"
agent loose '{"actions": 3}' --tools "$work/loose.json" --label plain-label --network bridge
agent nokey '{"actions": 3, "drop": "endpoint"}'
agent nosdk '{"actions": 3}' --android-sdk "$work/does-not-exist"
agent filesdk '{"actions": 3}' --android-sdk "$work/tools.json"

# fake `anthropic`: each call to messages.create answers the next list of blocks of $FAKE_REPLIES
mkdir -p "$work/fake/anthropic"
cat >"$work/fake/anthropic/__init__.py" <<'PY'
import json, os
class Obj:
    def __init__(self, fields): self.__dict__.update(fields)
    def model_dump(self, mode=None, exclude_none=None): return dict(self.__dict__)
class Anthropic:
    def __init__(self, max_retries=None, **kw):
        self.messages = self
    def create(self, **kw):
        with open(os.environ["FAKE_CALLS"], "a") as fh:
            fh.write(json.dumps(kw) + "\n")
        n = len(open(os.environ["FAKE_CALLS"]).read().splitlines()) - 1
        replies = json.load(open(os.environ["FAKE_REPLIES"]))
        blocks = replies[min(n, len(replies) - 1)]
        stop = "tool_use" if any(b["type"] == "tool_use" for b in blocks) else "end_turn"
        return Obj({"content": [Obj(b) for b in blocks], "stop_reason": stop,
                    "usage": Obj({"input_tokens": 7, "output_tokens": 5})})
PY

cat >"$work/cases.py" <<'PY'
import json, os, subprocess, sys
W, ROOT = sys.argv[1:3]
fails = 0
def case(name):
    def deco(fn):
        global fails
        try:
            fn(); print("ok: " + name)
        except Exception as e:
            fails += 1; print("FAIL: " + name + " -- " + (str(e) or type(e).__name__)[:300])
    return deco
def load(n):
    d = W + "/" + n
    rc = int(open(d + "/rc").read())
    err = open(d + "/err").read().strip().splitlines()
    calls = [c.split("\0")[:-1] for c in open(d + "/log").read().split("\1") if c]
    return rc, open(d + "/out").read(), (err[-1] if err else ""), [c for c in calls if c[:2] == ["run", "--rm"]]
def answer(n):
    rc, out, err, _ = load(n)
    assert rc == 0, "exit %d: %s" % (rc, err)
    return json.loads(out)

@case("AC3: a request without token_budget is accepted and answered with findings and tokens alone")
def _():
    a = answer("plain")
    assert a["findings"] == [{"kind": "tried", "case": 1, "text": "finished after 3"}], a["findings"]
    assert a["tokens"] == 4000000 and sorted(a) == ["findings", "tokens"], (a["tokens"], sorted(a))
@case("AC3: every action container is started by `docker run --rm` with the sandbox mounted at /work and the label")
def _():
    runs = load("plain")[3]
    assert len(runs) == 3, len(runs)
    for c in runs:
        assert "persona-uat=11111111-2222-3333-4444-555555555555" in c and any(x.endswith(":/work") for x in c), c
@case("AC3: no step limit: a provider that finishes only after 450 actions ends with its own finish, not a limit")
def _():
    a = answer("many")
    assert a["findings"] == [{"kind": "tried", "case": 1, "text": "finished after 450"}], a["findings"][:2]
    assert len(load("many")[3]) == 450
def pairs(call, flag, value):
    return any(call[i] == flag and call[i + 1] == value for i in range(len(call) - 1))
@case("AC5: with --android-sdk every action container (shell and gradle) mounts it read-only and sets "
      "ANDROID_HOME, before the image")
def _():
    answer("sdk"); runs = load("sdk")[3]
    assert len(runs) == 4
    for c in runs:
        img = min(i for i, x in enumerate(c) if "@sha256:" in x)
        assert pairs(c[:img], "-v", W + "/sdk:/opt/android-sdk:ro"), c
        assert pairs(c[:img], "-e", "ANDROID_HOME=/opt/android-sdk"), c
@case("AC5: without --android-sdk no action container has the mount or ANDROID_HOME")
def _():
    answer("plain")
    for c in load("plain")[3]:
        assert not any("android" in x.lower() for x in c), c

def transcript(n):
    f = W + "/" + n + "/transcript"
    assert os.path.isfile(f), "no transcript file"
    return open(f).read()
def refused(n):
    rc, out, err, runs = load(n)
    assert rc != 0 and not out and not runs, "exit %d, %d docker runs, stdout %r" % (rc, len(runs), out[:100])
@case("AC3: the transcript file holds the commands, their output and the finish line")
def _():
    answer("plain"); t = transcript("plain")
    for k in ("echo hi", "--version", "docker-said-hello", "finish"):
        assert k in t, k + " is not in the transcript"
@case("AC3: a failing provider: `persona-uat-agent: <cause>` in the transcript, non-zero exit, nothing on stdout")
def _():
    rc, out, _, _ = load("boom")
    assert rc != 0 and not out, (rc, out[:100])
    t = transcript("boom")
    assert any(l.startswith("persona-uat-agent: ") for l in t.splitlines()), t[-300:]
    assert "provider-boom-marker" in t and "echo hi" in t, t[-300:]
@case("AC3: the next request holds the model's turn and a user message with its tool_use_id")
def _():
    answer("plain")
    reqs = [json.loads(l) for l in open(W + "/plain/requests")]
    assert len(reqs) == 4, len(reqs)
    for k in range(3):
        m = reqs[k + 1]["messages"]
        at = [i for i, x in enumerate(m) if x["role"] == "assistant" and isinstance(x["content"], list)
              and [b.get("id") for b in x["content"]] == ["tu-%d" % k]]
        assert at, "no assistant turn tu-%d" % k
        after = [x for x in m[at[0] + 1:] if x["role"] == "user"]
        assert any(x.get("tool_use_id") == "tu-%d" % k for x in after), "no user message with tu-%d" % k
@case("AC3: a shell action without the model's turn and tool_use_id is outside the protocol")
def _():
    refused("bare")
@case("AC3: docker commands get no ANTHROPIC_ variable; the provider does")
def _():
    answer("plain")
    assert load("plain")[3] and not open(W + "/plain/log.env").read(), open(W + "/plain/log.env").read()
    got = json.load(open(W + "/plain/provider-env"))
    assert got == ["ANTHROPIC_API_KEY", "ANTHROPIC_IDENTITY_TOKEN_FILE"], got
@case("AC3: tool image references, --label and --network are taken as the driver gives them")
def _():
    answer("loose"); runs = load("loose")[3]
    assert len(runs) == 3 and all("plain-label" in c and "bridge" in c for c in runs), runs[:1]
    assert any("n/s:latest" in c for c in runs) and any("n/gr:latest" in c for c in runs), runs
@case("AC3: a request outside the contract (a key missing) is refused before any command")
def _():
    refused("nokey")
@case("AC5: an --android-sdk that is missing or a file is refused before any command")
def _():
    refused("nosdk"); refused("filesdk")

SHELL = {"action": "shell", "command": "echo hi"}
def text(t): return {"type": "text", "text": t}
def call(name): return {"type": "tool_use", "id": "toolu_1", "name": name, "input": SHELL}
AS_TEXT = [text('{"action": "shell", "command": "echo hi"} or {"action": {"type": "shell", "command": "x"}}')]
GO = [{"role": "user", "content": "go"}]
def provider(n, replies, messages=GO):
    d = W + "/provider-" + n
    os.makedirs(d)
    json.dump(replies, open(d + "/replies", "w"))
    env = dict(os.environ, PYTHONPATH=W + "/fake", PYTHONDONTWRITEBYTECODE="1", ANTHROPIC_API_KEY="test-key",
               FAKE_CALLS=d + "/calls", FAKE_REPLIES=d + "/replies")
    line = json.dumps({"model": "test-model-xyz", "system": "s", "messages": messages})
    r = subprocess.run([sys.executable, ROOT + "/bin/persona-uat-provider.py"], input=line + "\n", env=env,
                       capture_output=True, text=True, timeout=60)
    calls = len(open(d + "/calls").read().splitlines()) if os.path.exists(d + "/calls") else 0
    return r, calls
def acted(n, replies, want_calls):
    r, calls = provider(n, replies)
    assert r.returncode == 0 and calls == want_calls, (r.returncode, calls, r.stderr[-200:])
    a = json.loads(r.stdout)
    assert a["usage"]["tokens"] >= 12 and a["tool_use_id"] == "toolu_1", a
    assert a["assistant"] == replies[-1], a["assistant"]
    act = a["action"]
    assert act.get("type", act.get("action")) == "shell" and act["command"] == "echo hi", act
def no_action(n, reply):
    r, calls = provider(n, [reply])
    assert r.returncode != 0 and not r.stdout, (r.returncode, r.stdout[:100], calls)
    return calls
@case("provider: a call of the tool `act` is the action, answered with the model's turn and tool_use_id")
def _():
    acted("act", [[call("act")]], 1)
@case("provider: JSON with an action in text is not one: it asks once more and takes the tool call")
def _():
    acted("retry", [AS_TEXT, [call("act")]], 2)
@case("provider: text twice: non-zero exit, nothing on stdout")
def _():
    assert no_action("text", AS_TEXT) == 2, "it does not ask exactly once more"
@case("provider: a call of a tool not named `act` is not an action")
def _():
    no_action("other", [call("other")])
@case("provider: a message with a tool_use_id reaches the model as that call's tool_result")
def _():
    said = {"role": "user", "content": "exit status: 0", "tool_use_id": "toolu_0"}
    r, _ = provider("result", [[call("act")]], GO + [{"role": "assistant", "content": [call("act")]}, said])
    assert r.returncode == 0, r.stderr[-200:]
    last = json.loads(open(W + "/provider-result/calls").readline())["messages"][-1]
    assert last["role"] == "user" and "tool_use_id" not in last, last
    block = last["content"][0]
    assert block["type"] == "tool_result" and block["tool_use_id"] == "toolu_0", block
    assert "exit status: 0" in json.dumps(block["content"]), block
sys.exit(1 if fails else 0)
PY
python3 "$work/cases.py" "$work" "$root"
