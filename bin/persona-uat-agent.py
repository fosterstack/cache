#!/usr/bin/env python3
"""One persona's agent loop (REQ-UAT-001-AC1, AC4, AC5).

stdin : the driver's request JSON {persona, instructions, docs_dir, endpoint, image, model, token_budget, tools}
stdout: {"findings": [{"kind": "break"|"tried", "case": 1|2|3, "text": str} | {"kind": "info", "text": str}],
         "tokens": N, "transcript": str, "commands": [str], "actions": [{"tool", "argv", "exit"}]}
exit  : non-zero with NOTHING on stdout when the persona could not run (a provider that fails or leaves the protocol,
        a docker that cannot start): the driver then counts that persona as blocking, never as a pass.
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
# SHELL_ENV and DOCKER_ENV are duplicated verbatim in persona-uat.py (a test asserts they are equal)
SHELL_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TMPDIR")
DOCKER_ENV = ("DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
              "DOCKER_API_VERSION")
BASE_ENV = SHELL_ENV + DOCKER_ENV
MODEL_ENV_PREFIX = "ANTHROPIC_"      # the model identity; the provider alone receives it
ERR_LIMIT = 4000                     # characters of the provider's stderr kept in a Fail
OUT_LIMIT = 8000                     # characters of each stream returned to the model
ACTION_TOOLS = ("shell", "cosign", "kubectl", "gradle", "maven")
HEX = "0123456789abcdef"
DOCKER_OWN_FAILURE = 125             # docker's own exit status; 126 and 127 can be the command's


class Fail(Exception):
    pass


def child_env(with_model):
    env = {k: os.environ[k] for k in BASE_ENV if k in os.environ}
    if with_model:
        env.update({k: v for k, v in os.environ.items() if k.startswith(MODEL_ENV_PREFIX)})
    return env


def run_bounded(argv, stdin_text, timeout, env, cwd=None):
    """run argv with a hard timeout; on timeout the client gets SIGTERM (docker passes it on), then SIGKILL"""
    stdin = subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL
    p = subprocess.Popen(argv, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env=env, cwd=cwd, text=True, errors="replace", start_new_session=True)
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
    """an action as the protocol writes it ({"action": ...}), not as the provider outputs it ({"type": ...})"""
    return json.dumps({"action" if k == "type" else k: v for k, v in act.items()})


def add_turn(messages, act, turn, text):
    """the model's action and its result: as the provider's tool call if it was one, else as the protocol's JSON"""
    messages.append({"role": "assistant", "content": turn["assistant"] if turn else replay(act)})
    messages.append(dict({"role": "user", "content": text}, **({"tool_use_id": turn["tool_use_id"]} if turn else {})))


def case1(text):
    """a finding the agent itself makes: it always blocks"""
    return {"kind": "break", "case": 1, "text": text}


class Provider:
    """the persona's one provider process, started at its first call and kept to the end; its stderr goes to a file"""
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
            self.p = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err,
                                      env=child_env(True), start_new_session=True)
        deadline = time.monotonic() + timeout
        try:
            self.p.stdin.write(line.encode() + b"\n")
            self.p.stdin.flush()
        except OSError:
            pass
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
        err = provider.err.read().decode("utf-8", "replace").strip()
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
    if isinstance(a.get("assistant"), list) and isinstance(a.get("tool_use_id"), str):
        turn = {"assistant": a["assistant"], "tool_use_id": a["tool_use_id"]}
    return tokens, act, turn


JOURNAL_MAX_BYTES = 16 * 1024 * 1024
JOURNAL_LINE_MAX = 200000
TRANSCRIPT_MAX_BYTES = 16 * 1024 * 1024
RESERVE = 0.15                       # of the token budget: kept for the forced final finish call
FORCED_FINISH = ("You have reached your token budget and cannot run any more commands. Finish now, "
                 "by calling the act tool with {\"action\": \"finish\", \"findings\": [...]}, "
                 "reporting your findings so far (what you observed, quoting the failing step), and nothing else.")
HOLDER_PREFIX = "container:persona-uat-"
HOLDER_SUFFIX = "-holder"
LABEL_PREFIX = "persona-uat="
SCRUB = [re.compile(x) for x in (
    r"gh[pousr]_[A-Za-z0-9]{8,}", r"github_pat_[A-Za-z0-9_]{8,}", r"\bsk-[A-Za-z0-9_-]{12,}",
    r"\b(AKIA|ASIA)[0-9A-Z]{12,}", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{4,}", r"-----BEGIN",
    r"(?i)bearer[\s-]+\S+", r"(?i)password\s*[=:]\s*\S+")]
# gh[pousr]_ matches ghp_abcdefgh and refuses ghp_abc


def is_hex(text, length):
    return len(text) == length and all(c in HEX for c in text)


def is_digest_ref(value):
    name, at, digest = value.partition("@sha256:")
    return (bool(at) and name != "" and name[0] in "abcdefghijklmnopqrstuvwxyz0123456789" and "@" not in name
            and not any(c.isspace() for c in name) and is_hex(digest, 64))


def is_holder_network(value):
    return (value.startswith(HOLDER_PREFIX) and value.endswith(HOLDER_SUFFIX)
            and is_hex(value[len(HOLDER_PREFIX):-len(HOLDER_SUFFIX)], 8))


def is_label(value):
    parts = value[len(LABEL_PREFIX):].split("-")
    return (value.startswith(LABEL_PREFIX) and [len(x) for x in parts] == [8, 4, 4, 4, 12]
            and all(is_hex(x, len(x)) for x in parts))


def scrub(text, model):
    if model:
        text = text.replace(model, "[scrubbed]")
    for r in SCRUB:
        text = r.sub("[scrubbed]", text)
    return text


def run_shell(docker, image, sandbox, act, timeout, label=None, network=None):
    tail = ["sh", "-c", act["command"]] if "command" in act else list(act["args"])
    argv = docker + ["run", "--rm", "--network", network, "--label", label, "-v", "%s:/work" % sandbox, "-w", "/work",
                     image] + tail
    rc, out, err, timed_out = run_bounded(argv, None, timeout, child_env(False))
    if timed_out:
        ids = run_bounded(docker + ["ps", "-aq", "--filter", "label=" + label], None, 30, child_env(False))[1].split()
        if ids:
            run_bounded(docker + ["rm", "-f"] + ids, None, 60, child_env(False))
        return "timed out after %ss (the command was cut off)" % timeout, None, False
    if rc == DOCKER_OWN_FAILURE:
        raise Fail("docker could not run the shell action: %s" % " ".join(err.split())[:200])
    return "exit status: %d\nstdout:\n%s\nstderr:\n%s" % (rc, clip(out), clip(err)), (rc, out, err), True


def open_stream(path):
    """the driver's private file, outside the sandbox; a file that cannot be written means no run at all"""
    if not path:
        return None
    try:
        return open(path, "w", encoding="utf-8", errors="replace")
    except OSError as e:
        raise Fail("the transcript file cannot be written: %s" % e)


class DurableFile:
    """a file written one line at a time, each made durable before anything else happens; the line that would pass
    max_bytes is replaced by cap_line, and nothing is written after it"""
    def __init__(self, stream, max_bytes, cap_line):
        self.stream, self.max_bytes, self.cap_line = stream, max_bytes, cap_line
        self.written, self.capped = 0, False

    def write(self, line):
        if self.stream is None or self.capped:
            return
        size = len(line.encode("utf-8", "replace"))
        if self.written + size > self.max_bytes:
            line, self.capped = self.cap_line, True
            size = len(line.encode("utf-8", "replace"))
        self.written += size
        self.stream.write(line)
        self.stream.flush()
        os.fsync(self.stream.fileno())


def system_prompt(req):
    return "\n".join([
        "You are a simulated customer doing an acceptance test of a software product, in the role described below.",
        "The public documentation in your working directory (README.md and the docs) is a reference you may read, "
        "not the test; use the product's running endpoint. "
        "Do not clone the repository, do not read its source, "
        "do not look for internal documents: a real customer cannot.",
        "Use shell commands. Each command runs in a fresh minimal container whose "
        "working directory is /work (your documentation) on your private network, "
        "where the endpoint and tool endpoints below are reachable by the names given.",
        "Every turn ends with a call to the `act` tool, and with nothing after it. Its input is one JSON object. "
        "To run a command: {\"action\": \"shell\", \"tool\": \"shell\", \"command\": \"<sh command>\"}. "
        "To run another tool (cosign, kubectl, gradle, maven) give its args as a list: "
        "{\"action\": \"shell\", \"tool\": \"cosign\", \"args\": [\"version\"]}. "
        "For gradle and maven the FIRST element of args is the program (\"gradle\", \"mvn\"); "
        "for cosign and kubectl it is the subcommand. ",
        "When you are done: {\"action\": \"finish\", \"findings\": [{\"kind\": \"break\", \"case\": 1|2|3, "
        "\"text\": \"...\"} or {\"kind\": \"info\", \"text\": \"...\"} or "
        "{\"kind\": \"tried\", \"case\": 1|2|3, \"text\": \"...\"}]}. "
        "Add one tried line per thing you did in each case, so what you tried can be read.",
        "Each command's result comes back with its exit status, stdout and stderr. "
        "Report only what you observed, quoting the failing step.",
        "",
        "Your role and task:",
        req["instructions"],
    ])


def first_message(req):
    return "\n".join([
        "Endpoint: %s" % req["endpoint"],
        "Image under test: %s" % req["image"],
        "Tools available for this task (container id, endpoint and any kubeconfig file in your working directory): %s"
        % json.dumps(req["tools"], sort_keys=True),
        "Begin.",
    ])


class Persona:
    """one persona's run: the commands it executed, its transcript and its journal"""
    def __init__(self, a, req, tools, transcript):
        self.a, self.req, self.tools, self.transcript = a, req, tools, transcript
        self.docker = shlex.split(a.docker)
        self.commands, self.actions, self.shells = [], [], 0
        self.stream = DurableFile(
            open_stream(a.transcript_file), a.transcript_max_bytes,
            "[... the transcript file reached its cap (%d bytes): later actions are not written here ...]\n"
            % a.transcript_max_bytes)
        self.journal = DurableFile(open_stream(a.journal_file), a.journal_max_bytes,
                                   json.dumps({"t": "journal_cap", "max_bytes": a.journal_max_bytes}) + "\n")

    def note(self, entry):
        self.transcript.append(entry)
        self.stream.write(scrub(entry, self.req["model"]) + "\n")

    def record(self, rec):
        self.journal.write(json.dumps(rec) + "\n")

    def finish_in_reserve(self, provider, system, messages):
        """the one forced finish call: -> (tokens, findings, how the persona ended)"""
        self.note("[token budget reached: one forced finish call, then no more]")
        messages[-1] = dict(messages[-1], content=messages[-1]["content"] + "\n\n" + FORCED_FINISH)
        try:
            tokens, act, _ = call_provider(provider, self.req["model"], system, messages, self.a.provider_timeout)
        except Fail:
            tokens, act = 0, None
        if act is not None and act["type"] == "finish":
            self.note("[finish] %s" % json.dumps(act["findings"]))
            return tokens, act["findings"], "finish"
        self.note("[no finish within the budget]")
        return tokens, [case1("the persona did not finish within its budget (%d tokens): "
                              "its findings so far were lost" % self.req["token_budget"])], "budget"

    def execute(self, act, turn, messages):
        tool = act.get("tool", "shell")
        label = act["command"] if "command" in act else "%s %s" % (tool, " ".join(act["args"]))
        if tool not in ACTION_TOOLS or tool not in self.tools:
            text = "refused: unknown tool %r; the tools are %s" % (tool, ", ".join(ACTION_TOOLS))
            self.note("$ %s\n%s" % (label, text))
            add_turn(messages, act, turn, text)
            return
        model = self.req["model"]
        self.shells += 1
        self.commands.append(label)
        shown = scrub(label, model)
        cut = len(shown) > self.a.journal_line_max
        started = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # BEFORE the command is launched: a killed or timed-out command stays recoverable
        self.record(dict({"t": "action", "id": self.shells, "command": shown[:self.a.journal_line_max],
                          "started_at": started},
                         **({"command_truncated": True, "command_length": len(shown)} if cut else {})))
        text, res, _ = run_shell(self.docker, self.tools[tool], self.req["docs_dir"], act, self.a.shell_timeout,
                                 self.a.label, self.a.network)
        exit_status = res[0] if res else 124      # a timed-out action has no status of its own: 124, like timeout(1)
        self.actions.append({"tool": tool, "argv": ["sh", "-c", act["command"]] if "command" in act
                             else list(act["args"]), "exit": exit_status})
        out, err = (res[1], res[2]) if res else ("", "")
        self.record({"t": "result", "id": self.shells, "exit": exit_status,
                     "bytes": {"stdout": len(out.encode("utf-8", "replace")),
                               "stderr": len(err.encode("utf-8", "replace"))},
                     "truncated": {"stdout": len(out) > OUT_LIMIT, "stderr": len(err) > OUT_LIMIT}})
        self.note("$ %s\n%s" % (label, text))
        add_turn(messages, act, turn, text)

    def result(self, findings, used, ended):
        findings = list(findings or [])
        if ended == "finish" and self.shells == 0:
            findings.append(case1("the persona finished without running a single shell action: nothing was exercised"))
        model = self.req["model"]
        return {"findings": findings, "tokens": used,
                "transcript": scrub("\n".join(self.transcript) + "\n", model),
                "commands": [scrub(c, model) for c in self.commands],
                "actions": [dict(x, argv=[scrub(t, model) for t in x["argv"]]) for x in self.actions]}


def parse_args():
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
    return ap.parse_args()


def read_request(a):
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
    if not isinstance(tools, dict) or "shell" not in tools or not all(
            isinstance(v, str) and is_digest_ref(v) for v in tools.values()):
        raise Fail("the tools file is not a map of digest-pinned images with a shell")
    if not is_holder_network(a.network):
        raise Fail("--network must be container:<the persona's holder container> (a host network is refused)")
    if not is_label(a.label):
        raise Fail("--label is not persona-uat=<uuid>")
    return req, tools


def main():
    holder, providers = [], []
    a = parse_args()
    try:
        req, tools = read_request(a)
        # `python3` from PATH, not sys.executable: the SDK lives with the PATH's interpreter
        here = os.path.dirname(os.path.abspath(__file__))
        provider = Provider(shlex.split(a.provider_cmd) if a.provider_cmd
                            else ["python3", os.path.join(here, "persona-uat-provider.py")])
        providers.append(provider)
        system = system_prompt(req)
        messages = [{"role": "user", "content": first_message(req)}]
        transcript, findings, ended = [], None, "finish"
        holder.append(transcript)
        holder.append(req["model"])
        persona = Persona(a, req, tools, transcript)
        used = steps = 0
        while True:
            if used >= req["token_budget"] * (1 - RESERVE):
                tokens, findings, ended = persona.finish_in_reserve(provider, system, messages)
                used += tokens
                break
            if steps >= a.max_steps:
                persona.note("[step limit reached]")
                ended = "steplimit"
                findings = [case1("the persona did not finish: the step limit (%d model calls) was reached"
                                  % a.max_steps)]
                break
            tokens, act, turn = call_provider(provider, req["model"], system, messages, a.provider_timeout)
            steps += 1
            used += tokens
            if act["type"] == "finish":
                findings = act["findings"]
                persona.note("[finish] %s" % json.dumps(findings))
                break
            persona.execute(act, turn, messages)
        out = persona.result(findings, used, ended)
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
