#!/usr/bin/env bash
# proves: REQ-UAT-001-AC3, REQ-UAT-001-AC5
# The persona agent loop against a fake provider (scripted actions over the provider's line protocol) and a fake
# `docker` that logs each call's arguments. Cases: a request without token_budget is accepted; a provider that asks
# for more than 400 actions is not stopped by a step limit; --android-sdk adds exactly one read-only mount and
# ANDROID_HOME to every action container, and without it neither appears.
# PERSONA_AGENT_TEST_EXTRA='{"token_budget": 1}' adds keys to the request (used to prove the harness by hand).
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

# fake docker: logs each call (arguments NUL-separated, calls ended by \001); the action containers answer nothing
cat >"$work/docker" <<'SH'
#!/usr/bin/env bash
{ printf '%s\0' "$@"; printf '\001'; } >>"$FAKE_DOCKER_LOG"
SH
chmod +x "$work/docker"
# the log path cannot ride the agent's scrubbed environment: bake it into a per-case copy
mkdocker() { sed "s#\$FAKE_DOCKER_LOG#$1#" "$work/docker" >"$1.bin"; chmod +x "$1.bin"; }

# fake provider: N shell actions (alternating the shell and gradle tools), then a finish; the request count is
# kept in memory, the number of actions comes from the case's plan file
cat >"$work/provider.py" <<'PY'
import json, sys
n_actions = json.load(open(sys.argv[1]))["actions"]
calls = 0
for line in sys.stdin:
    json.loads(line)
    if calls < n_actions:
        act = ({"type": "shell", "command": "echo hi"} if calls % 2 == 0
               else {"type": "shell", "tool": "gradle", "args": ["gradle", "--version"]})
    else:
        act = {"type": "finish", "findings": [{"kind": "tried", "case": 1, "text": "finished after %d" % calls}]}
    calls += 1
    print(json.dumps({"usage": {"tokens": 1000000}, "action": act}), flush=True)
PY

# agent CASE ACTIONS [extra agent args]: runs the agent once; leaves rc, out, err, docker log in $work/CASE
agent() {
  local n=$1 acts=$2; shift 2; local d="$work/$n"; mkdir -p "$d/docs"
  echo "{\"actions\": $acts}" >"$d/plan.json"; : >"$d/log"; mkdocker "$d/log"
  python3 - "$d" <<'PY'
import json, os, sys
d = sys.argv[1]
req = {"persona": "android-developer", "instructions": "do the work", "docs_dir": d + "/docs",
       "endpoint": "http://endpoint:8080", "image": "n/i@sha256:" + "a" * 64, "model": "test-model-xyz", "tools": {}}
req.update(json.loads(os.environ.get("PERSONA_AGENT_TEST_EXTRA", "{}")))
json.dump(req, open(d + "/req.json", "w"))
PY
  local rc=0
  timeout 100 python3 "$agent" --docker "$d/log.bin" --tools "$work/tools.json" \
    --label persona-uat=11111111-2222-3333-4444-555555555555 --network container:persona-uat-deadbeef-holder \
    --provider-cmd "python3 $work/provider.py $d/plan.json" --shell-timeout 20 --provider-timeout 20 "$@" \
    <"$d/req.json" >"$d/out" 2>"$d/err" || rc=$?
  echo "$rc" >"$d/rc"
}
agent plain 3
agent many 450
agent sdk 4 --android-sdk "$work/sdk"

cat >"$work/cases.py" <<'PY'
import json, sys
W = sys.argv[1]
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

@case("AC3: a request without token_budget is accepted and answered with findings, tokens and transcript")
def _():
    a = answer("plain")
    assert a["findings"] == [{"kind": "tried", "case": 1, "text": "finished after 3"}], a["findings"]
    assert a["tokens"] == 4000000 and isinstance(a["transcript"], str), a["tokens"]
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
@case("AC5: with --android-sdk every action container (shell and gradle) mounts it read-only and sets ANDROID_HOME, before the image")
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
sys.exit(1 if fails else 0)
PY
python3 "$work/cases.py" "$work"
