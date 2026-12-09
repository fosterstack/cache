#!/usr/bin/env python3
"""One persona's agent loop (REQ-UAT-001-AC1, AC4, AC5).

stdin : the driver's request JSON {persona, instructions, docs_dir, endpoint, image, model, token_budget, tools}
stdout: {"findings": [{"kind": "blocking|friction", "text": str}], "tokens": N, "transcript": str, "commands": [str], "actions": [{"tool", "argv", "exit"}]}
        (`actions` records each executed action, in the order of `commands`: its TOOL, the argv handed to that tool's image and its exit status)
exit  : non-zero with NOTHING on stdout when the persona could not run (a provider that fails or leaves the protocol, a
        docker that cannot start): the driver then counts that persona as blocking, never as a pass.

The loop asks the provider (one process for the whole persona, one request line per call) for an action: run a shell command, or finish with findings. Every
shell command runs in the digest-pinned shell image through the driver's docker, with a FIXED argument vector: the model
supplies only the text after `sh -c`, never a docker option, so nothing it types can add a mount, a privilege or a
credential. The only mount is the persona's sandbox (the public docs). The token budget is a hard, cumulative stop:
15% of it is reserved for ONE forced final `finish` call. The loop works until 85% of the budget is spent, then asks once
for the findings so far; a model that cannot finish then (another action, a failing provider) is BLOCKING ("did not finish
within its budget"), never a pass. Tokens are the provider's own per-call numbers, summed. A step limit is the second stop,
for a model that spends nothing and never finishes. With --transcript-file every executed action is appended to that file
(scrubbed, flushed and fsynced) before the next model call, so a kill keeps what was completed.
"""
import argparse
import datetime
import json
import os
import re
import select
import shlex
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlparse

# environment handed to a child: a shell's own settings plus the docker client's; a job credential is never inherited
# SHELL_ENV and DOCKER_ENV are duplicated verbatim in persona-uat.py (a test asserts they are equal), so this process and the driver
# address the same docker daemon
SHELL_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TMPDIR")
DOCKER_ENV = ("DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_API_VERSION")
BASE_ENV = SHELL_ENV + DOCKER_ENV
MODEL_ENV_PREFIX = "ANTHROPIC_"      # the model identity (key or federated-identity variables); the provider alone receives it
ERR_LIMIT = 4000                     # characters of the provider's own stderr kept in a Fail (it reaches the encrypted transcript only)
OUT_LIMIT = 8000                     # characters of each stream returned to the model
ACTION_TOOLS = ("shell", "cosign", "kubectl", "gradle", "maven")
DIGEST_REF = re.compile(r"^[a-z0-9][^\s@]*@sha256:[0-9a-f]{64}$")
ATTEMPT = "persona-uat-provider-attempt: "      # the provider's line for each failed 5xx attempt
DOCKER_OWN_FAILURE = 125             # docker's exit status for ITS failure (daemon, image); 126/127 are indistinguishable from the command's own


class Fail(Exception):
    pass


def child_env(with_model):
    env = {k: os.environ[k] for k in BASE_ENV if k in os.environ}
    if with_model:
        env.update({k: v for k, v in os.environ.items() if k.startswith(MODEL_ENV_PREFIX)})
    return env


def run_bounded(argv, stdin_text, timeout, env, cwd=None):
    """run argv with a hard timeout; on timeout the client gets SIGTERM (docker proxies it to the container), then SIGKILL"""
    p = subprocess.Popen(argv, stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env, cwd=cwd, text=True, errors="replace", start_new_session=True)
    try:
        out, err = p.communicate(stdin_text, timeout=timeout)
        return p.returncode, out, err, False
    except subprocess.TimeoutExpired:
        for sig, wait in ((signal.SIGTERM, 5), (signal.SIGKILL, 30)):
            try:
                os.killpg(p.pid, sig)
            except ProcessLookupError:
                pass
            try:
                out, err = p.communicate(timeout=wait)
                break
            except subprocess.TimeoutExpired:
                continue
        else:
            out, err = "", ""
        return None, out or "", err or "", True


def clip(s, limit=OUT_LIMIT):
    return s if len(s) <= limit else s[:limit] + "\n[truncated: %d more characters]" % (len(s) - limit)


def replay(act):
    """an action as the model is told it said it: the protocol's own form ({"action": ...}), not the provider's output form ({"type": ...})"""
    return json.dumps({"action" if k == "type" else k: v for k, v in act.items()})


def add_turn(messages, act, turn, text):
    """the model's action and its result: as the provider's tool call when it was one (the result answers its tool_use_id), else as the protocol's own JSON text"""
    messages.append({"role": "assistant", "content": turn["assistant"] if turn else replay(act)})
    messages.append(dict({"role": "user", "content": text}, **({"tool_use_id": turn["tool_use_id"]} if turn else {})))


def case1(text):
    """a finding the agent itself makes: it always blocks"""
    return {"kind": "break", "case": 1, "text": text}


def ok_finding(f):
    if not isinstance(f, dict) or not isinstance(f.get("text"), str) or not f["text"].strip():
        return False
    if f.get("kind") == "info":
        return sorted(f) == ["kind", "text"]
    c = f.get("case")
    return f.get("kind") == "break" and sorted(f) == ["case", "kind", "text"] and type(c) is int and c in (1, 2, 3)


def valid_findings(fs):
    return (isinstance(fs, list) and all(isinstance(f, dict) and ok_finding(f) for f in fs))


class Provider:
    """the persona's ONE provider process, started at its first call and kept to the end: its SDK client exchanges the job's identity token once (a second exchange of
    the same token is refused, jti_reused). One request line in, one answer line out; its stderr goes to a file, read only when it fails."""
    def __init__(self, cmd):
        self.cmd, self.p, self.err, self.buf = cmd, None, None, b""

    def stop(self):
        """close its stdin, give it a moment to end, then end whatever of its group is left"""
        if self.p is None:
            return
        try:
            self.p.stdin.close()
        except OSError:
            pass
        try:
            self.p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(self.p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.p.wait()

    def ask(self, line, timeout):
        """-> (the answer line, None), or (None, the exit status or "timeout") when the provider did not answer"""
        if self.p is None:
            self.err = tempfile.TemporaryFile()
            self.p = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err, env=child_env(True), start_new_session=True)
        deadline = time.monotonic() + timeout
        try:
            self.p.stdin.write(line.encode() + b"\n")
            self.p.stdin.flush()
        except OSError:
            pass            # it is gone: the read below says so
        while b"\n" not in self.buf:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([self.p.stdout], [], [], left)[0]:
                return None, "timeout"
            more = os.read(self.p.stdout.fileno(), 65536)
            if not more:
                self.stop()
                return None, self.p.returncode
            self.buf += more
        out, _, self.buf = self.buf.partition(b"\n")
        return out.decode("utf-8", "replace"), None


def call_provider(provider, model, system, messages, timeout):
    out, why = provider.ask(json.dumps({"model": model, "system": system, "messages": messages}), timeout)
    if out is None:
        provider.stop()
        provider.err.seek(0)
        err = provider.err.read().decode("utf-8", "replace")
        lines = err.strip().split("\n")      # the final failure's marker lines first: the attempt lines of a 5xx (an earlier recovered one too) come after them
        err = "\n".join([l for l in lines if not l.startswith(ATTEMPT)] + [l for l in lines if l.startswith(ATTEMPT)])
        raise Fail("the provider failed (exit %s): %s" % (why, clip(scrub(err, model), ERR_LIMIT)))
    try:
        a = json.loads(out)
    except ValueError:
        provider.stop()
        raise Fail("the provider's answer is not JSON")
    tokens = a.get("usage", {}).get("tokens") if isinstance(a, dict) and isinstance(a.get("usage"), dict) else None
    act = a.get("action") if isinstance(a, dict) else None
    if isinstance(tokens, bool) or not isinstance(tokens, int) or tokens < 0 or not isinstance(act, dict):
        raise Fail("the provider's answer is outside the protocol")
    turn = {}
    if isinstance(a.get("assistant"), list) and isinstance(a.get("tool_use_id"), str):      # the provider's tool call: its blocks go back to the API as they came (thinking included)
        turn = {"assistant": a["assistant"], "tool_use_id": a["tool_use_id"]}
    if act.get("type") == "shell":
        t = act.get("tool", "shell")
        if not isinstance(t, str):
            raise Fail("the provider's action is outside the protocol")
        if t == "shell" or "tool" not in act:
            if isinstance(act.get("command"), str) and act["command"].strip() and "args" not in act:
                return tokens, act, turn
        else:
            if "command" not in act and isinstance(act.get("args"), list) and act["args"] and all(isinstance(x, str) for x in act["args"]):
                return tokens, act, turn
    if act.get("type") == "finish" and valid_findings(act.get("findings")):
        return tokens, act, turn
    raise Fail("the provider's action is outside the protocol")


JOURNAL_MAX_BYTES = 16 * 1024 * 1024         # the journal never grows past this (plus one cap record); records after it are not written and ONE journal_cap record says so
JOURNAL_LINE_MAX = 200000                    # a command longer than this many characters is journaled cut to it, with command_truncated true and its original length
TRANSCRIPT_MAX_BYTES = 16 * 1024 * 1024      # the streamed transcript file never grows past this; the first actions are kept and one marker says the rest was not written
RESERVE = 0.15                       # of the token budget: kept for the forced final finish call
FORCED_FINISH = ("You have reached your token budget and cannot run any more commands. Finish now, "
                 "by calling the act tool with {\"action\": \"finish\", \"findings\": [...]}, reporting your findings so far (what you observed, quoting the failing step), and nothing else.")
NETWORK_RE = re.compile(r"^container:persona-uat-[0-9a-f]{8}-holder\Z")      # the ONLY network a tool container may join: the persona's own holder (never the host's)
LABEL_RE = re.compile(r"^persona-uat=[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
SCRUB = [re.compile(x) for x in (r"gh[pousr]_[A-Za-z0-9]{8,}", r"github_pat_[A-Za-z0-9_]{8,}", r"\bsk-[A-Za-z0-9_-]{12,}", r"\b(AKIA|ASIA)[0-9A-Z]{12,}", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{4,}", r"-----BEGIN", r"(?i)bearer[\s-]+\S+", r"(?i)password\s*[=:]\s*\S+")]


def scrub(text, model):
    if model:
        text = text.replace(model, "[scrubbed]")
    for r in SCRUB:
        text = r.sub("[scrubbed]", text)
    return text


def unbounded_follow(act):
    """a `kubectl logs` command that follows (-f, --follow, a short-flag cluster starting with f) with no `timeout` in it never returns; the action runner cuts it off only after the whole shell timeout.
    Only that command's own words are judged, between shell separators."""
    text = act["command"].replace(";", " ; ").replace("|", " | ").replace("&", " & ") if "command" in act else None
    segments = [[]]
    for w in text.split() if text is not None else act["args"]:
        segments.append([]) if w in (";", "|", "&") else segments[-1].append(w)
    return any("logs" in words and "timeout" not in words and ("kubectl" in words or text is None)
               and any(w == "--follow" or (w.startswith("--follow=") and w != "--follow=false") or (w.startswith("-") and not w.startswith("--") and "f" in w[1:2]) for w in words)
               for words in segments)


def run_shell(docker, image, sandbox, act, timeout, label=None, network=None):
    # FIXED argument vector (pinned by the tests): the model's text is only ever after the image
    tail = ["sh", "-c", act["command"]] if "command" in act else list(act["args"])
    argv = docker + ["run", "--rm", "--network", network, "--label", label, "-v", "%s:/work" % sandbox, "-w", "/work", image] + tail
    rc, out, err, timed_out = run_bounded(argv, None, timeout, child_env(False))
    if timed_out:
        ids = run_bounded(docker + ["ps", "-aq", "--filter", "label=" + label], None, 30, child_env(False))[1].split()
        if ids:
            run_bounded(docker + ["rm", "-f"] + ids, None, 60, child_env(False))
        return "timed out after %ss (the command was cut off)" % timeout, None, False
    if rc == DOCKER_OWN_FAILURE:
        raise Fail("docker could not run the shell action: %s" % " ".join(err.split())[:200])      # one line: no part of docker's stderr can start a line of the agent's stderr
    return "exit status: %d\nstdout:\n%s\nstderr:\n%s" % (rc, clip(out), clip(err)), (rc, out, err), True


def open_stream(path):
    """the transcript file (the driver's private file, outside the sandbox); a file that cannot be written means no run at all"""
    if not path:
        return None
    try:
        return open(path, "w", encoding="utf-8", errors="replace")
    except OSError as e:
        raise Fail("the transcript file cannot be written: %s" % e)


def system_prompt(req):
    return "\n".join([
        "You are a simulated customer doing an acceptance test of a software product, in the role described below.",
        "The public documentation in your working directory (README.md and the docs) is a reference you may read, "
        "not the test; use the product's running endpoint. "
        "Do not clone the repository, do not read its source, do not look for internal documents: a real customer cannot.",
        "Use shell commands. Each command runs in a fresh minimal container whose "
        "working directory is /work (your documentation) on your private network, where the endpoint and tool endpoints below are reachable by the names given.",
        "Every turn ends with a call to the `act` tool, and with nothing after it. Its input is one JSON object. To run a command: {\"action\": \"shell\", \"tool\": \"shell\", \"command\": \"<sh command>\"}. "
        "To run another tool (cosign, kubectl, gradle, maven) give its args as a list: {\"action\": \"shell\", \"tool\": \"cosign\", \"args\": [\"version\"]}. "
        "For gradle and maven the FIRST element of args is the program (\"gradle\", \"mvn\"); for cosign and kubectl it is the subcommand. ",
        "When you are done: {\"action\": \"finish\", \"findings\": [{\"kind\": \"break\", \"case\": 1|2|3, "
        "\"text\": \"...\"} or {\"kind\": \"info\", \"text\": \"...\"}]}.",
        "Each command's result comes back with its exit status, stdout and stderr. Report only what you observed, quoting the failing step.",
        "",
        "Your role and task:",
        req["instructions"],
    ])


def first_message(req):
    return "\n".join([
        "Endpoint: %s" % req["endpoint"],
        "Image under test: %s" % req["image"],
        "Tools available for this task (container id, endpoint and any kubeconfig file in your working directory): %s" % json.dumps(req["tools"], sort_keys=True),
        "Begin.",
    ])


def main():
    holder, providers = [], []
    ap = argparse.ArgumentParser()
    ap.add_argument("--docker", required=True)
    ap.add_argument("--tools", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--network", required=True)
    ap.add_argument("--provider-cmd")
    ap.add_argument("--shell-timeout", type=int, default=300)
    ap.add_argument("--provider-timeout", type=int, default=600)
    ap.add_argument("--max-steps", type=int, default=400)
    ap.add_argument("--transcript-file")
    ap.add_argument("--journal-file")
    ap.add_argument("--journal-max-bytes", type=int, default=JOURNAL_MAX_BYTES)
    ap.add_argument("--journal-line-max", type=int, default=JOURNAL_LINE_MAX)
    ap.add_argument("--transcript-max-bytes", type=int, default=TRANSCRIPT_MAX_BYTES)
    a = ap.parse_args()
    try:
        req = json.loads(sys.stdin.read())
        keys = ("persona", "instructions", "docs_dir", "endpoint", "image", "model", "token_budget", "tools")
        if (not isinstance(req, dict) or [k for k in keys if k not in req] or not isinstance(req["token_budget"], int)
                or isinstance(req["token_budget"], bool) or req["token_budget"] <= 0 or not isinstance(req["tools"], dict)
                or not all(isinstance(req[k], str) and req[k] for k in ("instructions", "docs_dir", "endpoint", "model"))):
            raise Fail("the request is not the driver's contract")
        try:
            tools = json.load(open(a.tools))
        except (OSError, ValueError):
            raise Fail("the tools file is unreadable")
        if not isinstance(tools, dict) or "shell" not in tools or not all(isinstance(v, str) and DIGEST_REF.match(v) for v in tools.values()):
            raise Fail("the tools file is not a map of digest-pinned images with a shell")
        if not NETWORK_RE.match(a.network):
            raise Fail("--network must be container:<the persona's holder container> (a host network is refused)")
        if not LABEL_RE.match(a.label):
            raise Fail("--label is not persona-uat=<uuid>")
        docker = shlex.split(a.docker)
        # the provider is started with `python3` from PATH (never sys.executable: the SDK lives with the PATH's interpreter)
        provider = Provider(shlex.split(a.provider_cmd) if a.provider_cmd else ["python3", os.path.join(os.path.dirname(os.path.abspath(__file__)), "persona-uat-provider.py")])
        providers.append(provider)
        system = system_prompt(req)
        messages = [{"role": "user", "content": first_message(req)}]
        transcript, findings, ended = [], None, "finish"
        holder.append(transcript); holder.append(req["model"])
        used = steps = shells = 0
        commands, actions = [], []
        stream = open_stream(a.transcript_file)

        written = [0, False]
        jstream = open_stream(a.journal_file)
        jwritten = [0, False]

        def journal(rec):
            """one structured record (a JSON object on its own line), made durable before anything else happens; past the cap ONE journal_cap record says the rest is not written"""
            if jstream is None or jwritten[1]:
                return
            line = json.dumps(rec) + "\n"
            if jwritten[0] + len(line.encode("utf-8", "replace")) > a.journal_max_bytes:
                line, jwritten[1] = json.dumps({"t": "journal_cap", "max_bytes": a.journal_max_bytes}) + "\n", True
            jwritten[0] += len(line.encode("utf-8", "replace"))
            jstream.write(line)
            jstream.flush()
            os.fsync(jstream.fileno())

        def note(entry):
            """one transcript entry: kept in memory and, when asked, appended to the transcript file and made durable before anything else happens"""
            transcript.append(entry)
            if stream is not None and not written[1]:
                line = scrub(entry, req["model"]) + "\n"
                if written[0] + len(line.encode("utf-8", "replace")) > a.transcript_max_bytes:
                    line, written[1] = "[... the transcript file reached its cap (%d bytes): later actions are not written here ...]\n" % a.transcript_max_bytes, True
                written[0] += len(line.encode("utf-8", "replace"))
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
        while True:
            if used >= req["token_budget"] * (1 - RESERVE):
                # the reserve: ONE forced call asks for the findings so far; whatever else comes back, the persona did not finish within its budget
                note("[token budget reached: one forced finish call, then no more]")
                messages[-1] = dict(messages[-1], content=messages[-1]["content"] + "\n\n" + FORCED_FINISH)      # the last message is always the user's (the task or a tool result)
                try:
                    tokens, act, _ = call_provider(provider, req["model"], system, messages, a.provider_timeout)
                    used += tokens
                except Fail:
                    act = None
                if act is not None and act["type"] == "finish":
                    findings = act["findings"]
                    note("[finish] %s" % json.dumps(findings))
                else:
                    ended = "budget"
                    findings = [case1("the persona did not finish within its budget (%d tokens): "
                                      "its findings so far were lost" % req["token_budget"])]
                    note("[no finish within the budget]")
                break
            if steps >= a.max_steps:
                note("[step limit reached]")
                ended = "steplimit"
                findings = [case1("the persona did not finish: the step limit (%d model calls) was reached"
                                  % a.max_steps)]
                break
            tokens, act, turn = call_provider(provider, req["model"], system, messages, a.provider_timeout)
            steps += 1
            used += tokens
            if act["type"] == "finish":
                findings = act["findings"]
                note("[finish] %s" % json.dumps(findings))
                break
            tool = act.get("tool", "shell")
            label = act["command"] if "command" in act else "%s %s" % (tool, " ".join(act["args"]))
            if tool not in ACTION_TOOLS or tool not in tools:
                text = "refused: unknown tool %r; the tools are %s" % (tool, ", ".join(ACTION_TOOLS))
                note("$ %s\n%s" % (label, text))
                add_turn(messages, act, turn, text)
                continue
            if tool in ("shell", "kubectl") and unbounded_follow(act):
                text = "refused: `kubectl logs -f` never returns; read logs with a bounded command such as `kubectl logs --tail=200 deploy/fscache`"
                note("$ %s\n%s" % (label, text))
                add_turn(messages, act, turn, text)
                continue
            shells += 1
            commands.append(label)
            jid = shells
            shown = scrub(label, req["model"])
            cut = len(shown) > a.journal_line_max
            journal(dict({"t": "action", "id": jid, "command": shown[:a.journal_line_max], "started_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
                         **({"command_truncated": True, "command_length": len(shown)} if cut else {})))     # BEFORE the command is launched: a killed or timed-out command stays recoverable
            text, res, ran = run_shell(docker, tools[tool], req["docs_dir"], act, a.shell_timeout, a.label, a.network)
            actions.append({"tool": tool, "argv": ["sh", "-c", act["command"]] if "command" in act else list(act["args"]),
                            "exit": res[0] if res else 124})        # a timed-out action has no status of its own: 124, like timeout(1)
            o_, e_ = (res[1], res[2]) if res else ("", "")
            journal({"t": "result", "id": jid, "exit": res[0] if res else 124, "bytes": {"stdout": len(o_.encode("utf-8", "replace")), "stderr": len(e_.encode("utf-8", "replace"))},
                     "truncated": {"stdout": len(o_) > OUT_LIMIT, "stderr": len(e_) > OUT_LIMIT}})
            note("$ %s\n%s" % (label, text))
            add_turn(messages, act, turn, text)
        findings = list(findings or [])
        # a pass must be earned: the persona ran something, and a clean finish needs an answer from the endpoint
        if ended == "finish" and shells == 0:
            findings.append(case1("the persona finished without running a single shell action: nothing was exercised"))
        out = {"findings": findings, "tokens": used, "transcript": scrub("\n".join(transcript) + "\n", req["model"]), "commands": [scrub(c, req["model"]) for c in commands], "actions": [dict(x, argv=[scrub(t, req["model"]) for t in x["argv"]]) for x in actions]}
    except Fail as e:
        if holder:
            sys.stderr.write(scrub("\n".join(holder[0]), holder[1]) + "\n")
        sys.stderr.write("persona-uat-agent: %s\n" % e)
        return 1
    except Exception as e:      # the class alone: its message can quote a request or a path
        sys.stderr.write("persona-uat-agent: the agent crashed (%s)\n" % type(e).__name__)
        return 1
    finally:
        for pr in providers:
            pr.stop()
    sys.stdout.write(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
