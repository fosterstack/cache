#!/usr/bin/env python3
"""The persona UAT's model provider: one model call per request line (REQ-UAT-001-AC5).

stdin : one request per line: {"model": str, "system": str, "messages": [{"role", "content"}]}
stdout: one answer per line: {"usage": {"tokens": N}, "action": ACTION}
        a tool call adds "assistant" and "tool_use_id"
        ACTION: {"type": "shell", "command": str} | {"type": "shell", "tool": str, "args": [str]}
                | {"type": "finish", "findings": [FINDING]}
        FINDING: {"kind": "break"|"tried", "case": 1|2|3, "text": str} | {"kind": "info", "text": str}
exit  : non-zero with nothing on stdout when a request fails or a reply is not such an action; stderr says why.
"""
import json
import sys

MAX_TOKENS = 16000
RETRIES = 6
TOOL = {
    "name": "act",
    "description": "Your next action: run a command, or finish with your findings. "
                   "Every turn ends with a call to this tool.",
    "input_schema": {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": ["shell", "finish"]},
            "tool": {"type": "string"},
            "command": {"type": "string"},
            "args": {"type": "array", "items": {"type": "string"}},
            "findings": {"type": "array", "items": {"oneOf": [
                {"type": "object", "properties": {"kind": {"type": "string", "enum": ["break", "tried"]},
                                                  "case": {"type": "integer", "enum": [1, 2, 3]},
                                                  "text": {"type": "string"}},
                 "required": ["kind", "case", "text"], "additionalProperties": False},
                {"type": "object", "properties": {"kind": {"type": "string", "enum": ["info"]},
                                                  "text": {"type": "string"}},
                 "required": ["kind", "text"], "additionalProperties": False}]}},
        },
        "required": ["action"],
        "additionalProperties": False,
    },
}
TOOL_CHOICE = {"type": "auto", "disable_parallel_tool_use": True}      # a forced tool_choice is rejected when thinking
CORRECTIONS = 2          # error results a failed tool call gets per request before the persona fails


class BadAction(Exception):
    """an action that fails its check"""


def fail(msg):
    sys.stderr.write("persona-uat-provider: %s\n" % msg)
    sys.exit(1)


def ok_finding(f):
    if not isinstance(f, dict) or not isinstance(f.get("text"), str) or not f["text"].strip():
        return False
    if f.get("kind") == "info":
        return sorted(f) == ["kind", "text"]
    c = f.get("case")
    return (f.get("kind") in ("break", "tried") and sorted(f) == ["case", "kind", "text"]
            and type(c) is int and c in (1, 2, 3))


def finding(f):
    if not ok_finding(f):
        raise BadAction("a finding is not a break with its case or info")
    return dict(f)


def find_action(text):
    """the first JSON object in the reply that carries an `action` (a reply may wrap it in prose), else None"""
    dec = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch != "{":
            continue
        try:
            obj, _ = dec.raw_decode(text[i:])
        except ValueError:
            continue
        if isinstance(obj, dict) and "action" in obj:
            return obj


def check_action(obj):
    kind = obj.get("action")
    if kind == "shell":
        tool = obj.get("tool")
        if "tool" in obj and not isinstance(tool, str):
            raise BadAction("tool is not a string")
        if "tool" not in obj or tool == "shell":
            cmd = obj.get("command")
            if not isinstance(cmd, str) or not cmd.strip() or "args" in obj:
                raise BadAction("a shell action needs a non-empty command and no args")
            out = {"type": "shell", "command": cmd}
            if "tool" in obj:
                out = {"type": "shell", "tool": tool, "command": cmd}
            return out
        args = obj.get("args")
        if "command" in obj or not isinstance(args, list) or not args or not all(isinstance(x, str) for x in args):
            raise BadAction("a tool action needs args (a list of strings) and no command")
        return {"type": "shell", "tool": tool, "args": args}
    if kind == "finish":
        fs = obj.get("findings")
        if not isinstance(fs, list):
            raise BadAction("a finish needs a findings list")
        return {"type": "finish", "findings": [finding(f) for f in fs]}
    raise BadAction("unknown action")


def safe_id(v):
    """a request id as the API writes it, else "none": it reaches the job log"""
    ok = isinstance(v, str) and v.isascii() and v.replace("_", "").replace("-", "").isalnum() and len(v) <= 64
    return v if ok else "none"


def reply_shape(resp, text):
    """the stop reason, the content block types and the text length of a reply, never its text"""
    def word(v):
        return v if isinstance(v, str) and v.isascii() and v.replace("_", "").isalnum() and len(v) <= 20 else "other"
    blocks = ",".join(word(getattr(b, "type", None)) for b in list(resp.content)[:5]) or "none"
    shape = " (stop_reason=%s; blocks=%s; text_len=%d" % (word(getattr(resp, "stop_reason", None)), blocks, len(text))
    category = word(getattr(getattr(resp, "stop_details", None), "category", None))
    rid = safe_id(getattr(resp, "_request_id", None))
    shape += "; category=%s" % category if category != "other" else ""
    return shape + ("; request_id=%s)" % rid if rid != "none" else ")")


ASK_ACTION = ("Your reply did not call the act tool. "
              "Call the act tool now with your next action (the JSON action, nothing else).")


def error_type(e):
    body = getattr(e, "body", None)
    t = body.get("error", {}).get("type") if isinstance(body, dict) and isinstance(body.get("error"), dict) else None
    return t if isinstance(t, str) and t.isascii() and t.replace("_", "").isalpha() and len(t) <= 40 else "none"


def api_message(e):
    """the API's message for a 4xx: printable ASCII, one line, 200 characters at most, else "" """
    body = getattr(e, "body", None)
    err = body.get("error") if isinstance(body, dict) else None
    msg = err.get("message") if isinstance(err, dict) else None
    status = getattr(e, "status_code", None)
    if not isinstance(msg, str) or isinstance(status, bool) or not isinstance(status, int) or not 400 <= status < 500:
        return ""
    return "".join(c if " " <= c <= "~" else "?" for c in " ".join(msg.split()))[:200]


def wire(m):
    """a message as the API takes it: an answer to a tool call becomes its tool_result block"""
    if isinstance(m, dict) and "tool_use_id" in m:
        result = {"type": "tool_result", "tool_use_id": m["tool_use_id"], "content": m["content"]}
        if m.get("is_error"):
            result["is_error"] = True
        return {"role": m["role"], "content": [result]}
    return m


def create(client, req, messages):
    return client.messages.create(model=req["model"], max_tokens=MAX_TOKENS, system=req["system"],
                                  messages=[wire(m) for m in messages], tools=[TOOL], tool_choice=TOOL_CHOICE)


def tool_call(resp):
    """the tool_use block of a reply that ended in one, else None"""
    if getattr(resp, "stop_reason", None) != "tool_use":
        return None
    call = next((b for b in resp.content if getattr(b, "type", None) == "tool_use"), None)
    if call is not None and getattr(call, "name", None) != "act":
        fail("the reply calls a tool that is not the act tool")
    return call


def serve():
    client = None
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            req = json.loads(line)
        except ValueError:
            fail("the request is not JSON")
        if (not isinstance(req, dict) or not isinstance(req.get("model"), str) or not req["model"].strip()
                or not isinstance(req.get("system"), str) or not isinstance(req.get("messages"), list)
                or not req["messages"]):
            fail("the request needs a model, a system prompt and messages")
        if client is None:
            import anthropic
            client = anthropic.Anthropic(max_retries=RETRIES)
        messages, total, asked, fixes = req["messages"], 0, False, 0
        while True:
            resp = create(client, req, messages)
            text = "".join(b.text for b in resp.content if getattr(b, "type", None) == "text")
            u = resp.usage
            tokens = getattr(u, "input_tokens", None), getattr(u, "output_tokens", None)
            if any(isinstance(t, bool) or not isinstance(t, int) or t < 0 for t in tokens):
                fail("the reply carries no usable token count")
            total += tokens[0] + tokens[1]
            call = tool_call(resp)
            if call is not None:
                # the agent replays the turn as received, thinking blocks included, with the tool's result
                turn = [b.model_dump(mode="json", exclude_none=True) for b in resp.content]
                try:
                    if not isinstance(call.input, dict):
                        raise BadAction("the tool call's input is not an object")
                    action = check_action(call.input)
                except BadAction as e:
                    if fixes == CORRECTIONS:
                        fail(str(e))
                    fixes += 1
                    messages = messages + [{"role": "assistant", "content": turn},
                                           {"role": "user", "tool_use_id": call.id, "content": str(e),
                                            "is_error": True}]
                    continue
                extra = {"assistant": turn, "tool_use_id": call.id}
                break
            obj = find_action(text)
            if obj is not None:
                try:
                    action = check_action(obj)
                except BadAction as e:
                    fail(str(e))
                extra = {}
                break
            if asked or getattr(resp, "stop_reason", None) == "refusal":
                fail("the reply holds no JSON action" + reply_shape(resp, text))
            # a model may end its turn with prose and no action: one corrective turn asks for the action alone
            asked = True
            messages = messages + ([{"role": "assistant", "content": text}] if text.strip() else [])
            messages.append({"role": "user", "content": ASK_ACTION})
        print(json.dumps(dict({"usage": {"tokens": total}, "action": action}, **extra)), flush=True)

try:
    serve()
except SystemExit:
    raise
except Exception as e:
    # the error class and HTTP status, never the message: it can quote a request
    status = getattr(e, "status_code", None) or "none"
    sys.stderr.write("persona-uat-provider-reason: %s HTTP %s\n" % (type(e).__name__, status))
    if type(e).__name__ != "WorkloadIdentityError":
        sys.stderr.write("persona-uat-provider-detail: request_id=%s error_type=%s max_tokens=%d\n"
                         % (safe_id(getattr(e, "request_id", None)), error_type(e), MAX_TOKENS))
        if api_message(e):
            sys.stderr.write("persona-uat-provider-message: %s\n" % api_message(e))
    else:
        # the SDK holds only the provider's OAuth fields in this error (no token)
        fields = (getattr(e, a, None) for a in ("error", "error_description", "request_id"))
        vals = [" ".join(v.split()) if isinstance(v, str) and v.strip() else "none" for v in fields]
        sys.stderr.write("persona-uat-provider-detail: %s\n" % " ".join(vals))
    fail("%s: %s" % (type(e).__name__, str(e)[:300]))
