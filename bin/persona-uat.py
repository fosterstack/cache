#!/usr/bin/env python3
"""The persona UAT driver (REQ-UAT-001).

  persona-uat.py --image REF@sha256:... --repo DIR --out DIR --tools FILE --previous TAG [--docker CMD]
                 [--recipient CERT] --agent CMD [--port N] [--ready-timeout S] [--agent-timeout S]
  env PERSONA_UAT_MODEL (required), PERSONA_UAT_TOKEN_BUDGET (default 400000)

Exit status: 0 clean (info and a case 3 break never fail), 1 a persona with a case 1 or 2 break or a failed
encryption, 2 a refused configuration (nothing was started), 3 the public docs are missing.
"""
import argparse
import fcntl
import warnings
import itertools
import json
import os
import re
import shlex
import shutil
import stat
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import base64
import uuid

warnings.simplefilter("ignore")        # nothing but the fixed lines is ever printed: no interpreter warning either
RC_PERSONAS = ("gradle-platform-engineer", "maven-jenkins-ci", "readme-evaluator", "on-call-engineer")
# the tag the personas job of promote.yml pushed the candidate under on the runner's registry; the on-call engineer's
# cluster holds it under that name
RC_TAG = "rc"
TOOLS_FOR = {"maven-jenkins-ci": ("jenkins", "gitlab-runner"), "on-call-engineer": ("kind",)}
DIGEST_REF = re.compile(r"^[a-z0-9][^\s@]*@sha256:[0-9a-f]{64}$")
TOOL_KEYS = ("capture", "cosign", "gitlab-runner", "gradle", "jenkins", "kind", "kubectl", "maven", "shell")
KIND_NAME = "persona-uat"
KIND_NODE = KIND_NAME + "-control-plane"
KIND_SERVER = "https://%s:6443" % KIND_NODE  # the persona reaches the kind API server by the node's name
PERSONA_NS = "persona"
JENKINS_ENV = "JAVA_OPTS=-Djenkins.install.runSetupWizard=false"
ENDPOINT_ENV = "FSCACHE_ANONYMOUS_LEVEL=readwrite"
URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s'\"<>)\]]+")  # matches https://a.org/x, refuses a.org/x
METRIC = "fscache_http_requests_total"
DEFAULT_BUDGET = 400000
JOB_BUDGET = 6600  # seconds: the 120-minute job minus setup and cleanup; agent timeouts are cut from what is left
EVALUATOR_SECONDS = 600  # "an evaluator with only the README and ten minutes" (AC1): never more
MIN_PERSONA_SECONDS = 300   # a persona that cannot be given this long is blocking (cannot prove), never run
TRANSCRIPT_CAP = 16 * 1024 * 1024 + 4096  # the agent's own cap (16 MiB) plus its one cap marker line
SETTLE_QUIET = 3.0          # seconds of an unchanged request counter before a persona's window is closed
SETTLE_MAX = 20.0           # the ceiling: a counter that never settles makes the persona blocking
DEFAULT_PORT = 38080  # never 8080: the docs' `kubectl port-forward svc/fscache 8080:80` must work beside the driver
TOKEN_MARGIN = 900          # seconds the persona's kubeconfig token outlives --agent-timeout
# the environment an agent and the docker client get: a shell's settings and the docker client's, never a job
# credential; the agent also gets the model identity (names starting with the provider's prefix)
# SHELL_ENV and DOCKER_ENV are duplicated in persona-uat-agent.py (a test asserts they are equal)
SHELL_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TMPDIR")
DOCKER_ENV = ("DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY",
              "DOCKER_CERT_PATH", "DOCKER_API_VERSION")
BASE_ENV = SHELL_ENV + DOCKER_ENV
MODEL_ENV_PREFIX = "ANTHROPIC_"
# docs a customer can read: README.md and the TOP-LEVEL docs/*.md; unreleased notes are not public yet
DOCS_EXCLUDE = ("next-release-notes.md",)

STATUS = ("This release has already passed a release audit: reviewers read the code; they did not run it. "
          "Your job is to find the bugs the audit missed, by actually running the application. "
          "You are a first-time user running UAT on our new release: ")
INSTRUCTIONS = {
    "gradle-platform-engineer": STATUS + (
        "a Gradle platform engineer setting up this cache. Point a Gradle build at the cache running on your "
        "Endpoint: line and configure the proxy settings your company needs. Did it work as expected?"),
    "maven-jenkins-ci": STATUS + (
        "a Maven user whose builds run in CI on Jenkins and on a GitLab runner. Wire a Maven "
        "build to the cache running on your Endpoint: line from a Jenkins job, using the Jenkins container you are "
        "given; a GitLab runner container "
        "is given too (see the environment "
        "limits: do not try to run a GitLab job, report what a customer could not do here as info)."),
    "readme-evaluator": STATUS + (
        "an evaluator who has only the README and ten minutes. Decide, from the README alone, what the product "
        "is, then get a working result within ten minutes against the cache running on your Endpoint: line: store and "
        "fetch an object. "
        "Do not open any other document."),
}
RC_ON_CALL = STATUS + (
    "an on-call engineer in the middle of an incident, the operator of our own product, in a test: the "
    "Kubernetes cluster you are given is built for this test. "
    "First, before anything else, make two requests to the product's running endpoint (the one on your Endpoint: "
    "line): a PUT of a small test blob (`curl -X PUT --data hello <endpoint>/probe/first`) and a GET of the same path, "
    "and report both answers "
    "(the endpoint's request counter counts these two, and does not count /healthz). "
    "That endpoint runs the same release candidate image as the one you are given below, outside the cluster. "
    "The cluster (its kubeconfig is in your working directory) is empty: it runs no "
    "release of this product. Install release {previous} (the image "
    "ghcr.io/fosterstack/cache:{previous}, which the cluster can pull), "
    "then perform an upgrade from it to the release candidate image {ref}, which is already in the "
    "cluster's node (use exactly that reference with imagePullPolicy IfNotPresent: the cluster cannot pull it), then a "
    "rollback to {previous}, "
    "and find and read the logs that show what the upgrade and the rollback did, and report what they say. "
    "Every kubectl command needs `--kubeconfig kubeconfig` (the file in your working directory). "
    "A foreground `kubectl logs -f` never returns while the pod runs and is cut off after 300 seconds (limit (a): each "
    "command runs in its own container), so read logs with a bounded command "
    "such as `kubectl logs --tail=200 deploy/fscache`, never with -f.")
LIMITS = (
    "each command runs in its own disposable container, so a foreground `kubectl port-forward` followed by commands "
    "'in another terminal' cannot be held across actions",
    "there is no pre-seeded Jenkins job or credentials and no GitLab server or runner registration (the GitLab runner "
    "container exposes its metrics endpoint only)",
    "these tools are not in the sandbox: gh, docker, jq (and kubectl exec is not permitted)",
    "the provenance step that needs GitHub's attestation store (`gh attestation verify`) cannot run in the sandbox",
)
LIMIT_LATEST = ("the release under test is not published yet: "
                "releases/latest resolves to the previous release ({})")


def env_limits(previous):
    return "; ".join("(%s) %s" % (k, t) for k, t in zip("abcde", LIMITS + (LIMIT_LATEST.format(previous),)))


CLASSIFY_TAIL = (
    "Classify everything you find. A finding is a break only when it is broken behavior of the product: "
    "the server exits or restarts, "
    "a request hangs, a 5xx answer, a GET returns other bytes than stored, stored data lost after a clean restart, a "
    "request "
    "served without valid credentials while auth is on, secrets or another key's data exposed. "
    "Quote the commands and output of each break exactly. "
    "A documented step that fails as written (unless what fails is one of the behaviors above), "
    "and anything about wording, docs, links or friction, is info (information only), "
    "also when everything works but something is confusing, slow or easy to get wrong. Report nothing you did not "
    "observe.")
# The three cases and their verdicts: the owner, Dec 1 2026 (REQ-UAT-001-AC7, AC8).
CASES = (
    " Test the product in three cases, in this order. "
    "Case 1: your day-to-day happy path, finished first: execute the product along one or more happy paths your end "
    "user will take, doing the things your end user does on a day to day basis. "
    "Case 2: only when case 1 had no break, do at least ten different edge uses, things one end user out of "
    "thousands may do one time a year or one time ever, that our end users will actually try. Does it break the "
    "application? "
    "Case 3: only when case 2 had no break, make at least ten different break attempts, things you would expect "
    "may break the application and no end user would probably ever do, such as wrong configs, odd clients, "
    "restarts mid-upload and full disks. "
    "The documentation is a reference you may read, not the test. "
    "Report each finding as a break with its case (1, 2 or 3), or as info; "
    "also report one line for each thing you tried, as tried with its case. ")


def classify(previous):
    return (CASES + "Environment limits (report each as info, not as a break; "
            "they are limits of this test environment, not defects of the documentation): " + env_limits(previous)
            + ". A step that can run in the sandbox is judged as written: "
            "if it fails, that is info (information only), "
            "unless the failure is broken product behavior as listed below, which is a break. " + CLASSIFY_TAIL)


# The driver's own source holds no model or vendor name (a rule the tests enforce), so the scan's list is assembled from
# parts.
CRED_RES = [re.compile(x) for x in (
    r"gh[pousr]_[A-Za-z0-9]{8,}",                       # matches ghp_abcd1234, refuses ghp_abc
    r"github_pat_[A-Za-z0-9_]{8,}",                     # matches github_pat_abcd1234, refuses github_pat_abc
    r"\b(AKIA|ASIA)[0-9A-Z]{12,}",                      # matches AKIAABCDEFGHIJKL, refuses AKIA123
    r"\bsk-[A-Za-z0-9_-]{12,}",                         # matches sk-abcdefghijkl, refuses sk-abc
    r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}",             # matches Bearer abcdefgh, refuses Bearer abc
    r"-----BEGIN",                                      # matches -----BEGIN KEY, refuses BEGIN KEY
    r"\bxox[abprs]-[A-Za-z0-9-]{8,}",                   # matches xoxb-abcdefgh, refuses xoxb-abc
    r"\bAIza[0-9A-Za-z_-]{16,}",                        # matches AIzaabcdefghijklmnop, refuses AIza123
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{4,}",      # matches eyJabcdefghij.abcd, refuses eyJabc.abcd
    r"[A-Fa-f0-9]{32,}",                                # matches 32 hex digits, refuses 31
    # matches authorization: basic abc, refuses authorization: abc
    r"(?i)authorization[\"']?\s*[:=]\s*[\"']?(basic|bearer|token)\s+[\"']?\S+",
    r"(?i)[A-Za-z0-9_.-]{0,64}(secret|token|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key)"
    r"[A-Za-z0-9_.-]{0,64}[\"']?\s*[=:]\s*[\"']?[^\s\"']{8,}",     # matches api_key=abcdefgh, refuses api_key=abc
    r"(?i)\b(password|passwd|pwd|secret|token)[\"']?\s*[=:]\s*[\"']?[^\s\"']{4,}")]
# matches password: abcd, refuses password: abc


class Refuse(Exception):
    """a configuration the driver will not run (exit 2): nothing has been started"""


def log(msg):
    sys.stderr.write("persona-uat: %s\n" % msg)


def clean_env(extra_prefix=None):
    env = {k: os.environ[k] for k in BASE_ENV if k in os.environ}
    if extra_prefix:
        env.update({k: v for k, v in os.environ.items() if k.startswith(extra_prefix)})
    return env


class TranscriptFile:
    """a transcript kept in the agent's streamed file: `prefix` text first, then the file (read bounded, never whole
    into memory)"""
    def __init__(self, prefix, path, journal=None):
        self.prefix, self.path, self.journal = prefix, path, journal


# --- the network capture sidecar: what the persona's commands actually contacted ---
# what the sidecar captures: EVERY IPv6 packet (a filter on IPv6 protocol fields cannot see through extension headers
# such as hop-by-hop or destination options, and would drop what it cannot classify; the parser lists the destination of
# whatever it is not sure is a reply or an ordinary non-start packet), every UDP packet (DNS included), ICMP, and the
# first packet (SYN, no ACK) of every IPv4 TCP connection. Only packets that LEAVE the namespace (-Q out)
CAPTURE_FILTER = "ip6 or udp or icmp or (tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn)"
CAPTURE_ARGS = ["-i", "any", "-Q", "out", "-nn", "-l", "-tt", "-U", "-s", "1500", "-Z", "root", CAPTURE_FILTER]
CAPTURE_MAX_BYTES = 8 * 1024 * 1024        # the sidecar's log is read up to this; more is reported as truncated
CAPTURE_READY_SECONDS = 15
CAPTURE_LOG_SECONDS = 60                   # `docker logs` may take this long to be read
RESOLVER_ADDR = "127.0.0.11"  # Docker's embedded DNS, inside every container's namespace on a user-defined network
TOOL_PORT = {"jenkins": 1, "gitlab-runner": 2}  # the offset above --port at which a tool container publishes
# the persona's own network members: its endpoint under test, Jenkins, the runner, the kind node
MEMBER_NAMES = ("endpoint", "jenkins", "gitlab-runner", KIND_NODE)
_ARPA = (".in-addr.arpa", ".ip6.arpa")
_DNS_RR = ("A", "AAAA", "CNAME")
# matches "1.5 IP 10.0.0.2.5000 > 1.1.1.1.443: x", refuses "garbage"
_PKT_RE = re.compile(r"^\d+(?:\.\d+)?\s+(?:(?:\S+\s+)?(?:In|Out|P|B|M)\s+)?IP6?\s+(\S+)\s+>\s+(\S+?):\s+(.*)$")
# matches "7+ A? a.org. (20)", refuses "7 A a.org"
_Q_RE = re.compile(r"^(\d+)[+*|%-]*\s+(?:\[[^\]]*\]\s+)*[A-Za-z0-9]+\?\s+(\S+?)\.?\s+\(")
# matches "7 1/0/0 A 1.2.3.4 (40)", refuses "7 A 1.2.3.4"
_A_RE = re.compile(r"^(\d+)[*|%-]*\s+(?:[A-Za-z]+\s+)?(\d+)/\d+/\d+\s*(.*?)\s*\(\d+\)\s*$")
_FOOT = (("captured", "captured"), ("received", "received by filter"), ("dropped", "dropped by kernel"))


def _norm(addr):
    import ipaddress
    try:
        return ipaddress.ip_address(addr).compressed.lower()
    except ValueError:
        return addr.lower()


def _split(tok, no_port):
    """ADDRESS and PORT of a tcpdump -nn endpoint (`10.0.0.2.5000`, `fd00::2.40000`); ICMP endpoints carry no port"""
    if no_port:
        return _norm(tok), None
    import ipaddress
    try:
        ipaddress.ip_address(tok)  # a whole address, such as an IPv4-mapped `::ffff:10.0.0.1`: no port to strip
        return _norm(tok), None
    except ValueError:
        pass
    a, _, port = tok.rpartition(".")
    return (_norm(a), port) if port.isdigit() and a else (_norm(tok), None)


def parse_capture(text, hit_cap):
    """-> {"names": {DNS names asked for or answered}, "addrs": {destinations no CORRELATED DNS answer named},
    "uncorrelated": {addresses a DNS answer named without a captured query for it},
    "reason": why the observation is incomplete, or None}. Read from tcpdump's `-nn -tt` text. Every destination is a
    contact except Docker's embedded resolver (127.0.0.11); replies from
    it and DNS answers are not contacts. A capture is complete only when it has tcpdump's header, every line is a packet
    line or tcpdump's own notice, no packet was truncated or
    dropped, all three summary lines are present, and it was not cut at the read cap."""
    names, conns, qnames, answered, unc = set(), [], {}, {}, set()
    header, foot, dropped, bad, trunc = False, set(), 0, None, False
    for ln in text.replace("\x00", "").splitlines():
        if not ln.strip():
            continue
        if "[|" in ln:
            trunc = True
        if ln.startswith("listening on "):
            header = True
            continue
        if ln.startswith(("tcpdump:", "(Promiscuous mode not supported on")) or ln == "dropped privs to root":
            continue  # tcpdump's own notices
        hit = False
        count, _, summary = ln.partition(" ")
        for key, words in _FOOT:
            if count.isdecimal() and summary in ("packets " + words, "packet " + words):
                foot.add(key)
                if key == "dropped":
                    dropped = int(count)
                hit = True
        if hit:
            continue
        m = _PKT_RE.match(ln)
        if not m:
            bad = bad or ln[:60]
            continue
        src_t, dst_t, rest = m.group(1), m.group(2), m.group(3)
        icmp = rest.startswith("ICMP")
        src, sport = _split(src_t, icmp)
        dst, dport = _split(dst_t, icmp)
        q = _Q_RE.match(rest) if dport == "53" else None
        if q:
            qname = q.group(2).lower()
            qnames[q.group(1)] = qname
            if not qname.endswith(_ARPA):
                names.add(qname)
        elif sport == "53" and _A_RE.match(rest):
            am = _A_RE.match(rest)
            qname = qnames.get(am.group(1))
            for rr in am.group(3).split(", "):
                parts = rr.split(None, 1)
                if len(parts) == 2 and parts[0] in _DNS_RR:
                    val = parts[1].strip().rstrip(".").lower()
                    if parts[0] == "CNAME":
                        if not val.endswith(_ARPA):
                            names.add(val)
                    elif val:
                        if qname:
                            answered[_norm(val)] = qname
                        else:
                            unc.add(_norm(val))
            continue
        if rest.startswith("Flags ["):
            fl = rest[len("Flags ["):].split("]", 1)[0]
            if "S" not in fl or "." in fl:
                continue  # not the first packet of a connection
        if src == RESOLVER_ADDR or dst == RESOLVER_ADDR:
            continue  # Docker's embedded resolver: its replies and the persona's own lookups
        conns.append(dst)
    addrs = {c for c in conns if c not in answered}
    reason = None
    if not header:
        reason = "the capture output is unreadable (no tcpdump header)"
    elif hit_cap:
        reason = "the capture output was truncated at the read cap (%d bytes)" % CAPTURE_MAX_BYTES
    elif bad:
        reason = "the capture holds an unrecognized line (%s)" % bad
    elif trunc:
        reason = "the capture holds a truncated packet (a packet the filter saw was cut before it could be read)"
    elif len(foot) < 3:
        reason = "the capture did not end cleanly (tcpdump's summary of packets is incomplete)"
    elif dropped:
        reason = "the kernel dropped %d packets" % dropped
    return {"names": names, "addrs": addrs, "uncorrelated": unc & addrs, "reason": reason}


def capture_logs(docker, cid, cap=CAPTURE_MAX_BYTES):
    """-> (the sidecar's log text, hit): its stdout and stderr read up to `cap` bytes; hit is True when there was more.
    Raises OSError when docker cannot be run"""
    p = subprocess.Popen(docker.cmd + ["logs", cid], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=clean_env())
    try:
        blob = p.stdout.read(cap + 1)
        hit = len(blob) > cap
        if hit:
            p.kill()
    finally:
        p.stdout.close()
        try:
            p.wait(timeout=30)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    return blob[:cap].decode("utf-8", "replace"), hit


def holder_command(net, image):
    """the persona's network holder: ONE long-lived container that owns the network namespace every tool container and
    the capture sidecar join. The shell image's own `sleep` as the
    entrypoint (no shell), no capability, a read-only root, no mount, no environment, nothing published"""
    return ["run", "-d", "--name", net + "-holder", "--network", net, "--cap-drop", "ALL", "--read-only",
            "--security-opt", "no-new-privileges", "--entrypoint", "/bin/sleep", image, "86400"]


def capture_command(image, holder):
    """the sidecar's `docker run` arguments: FIXED. The holder's network namespace (so it sees everything the
    short-lived tool containers do), NET_RAW, plus SETUID and SETGID that `-Z root` needs (without them tcpdump exits
    at once on "Couldn't change to 'root'"), a read-only root, no mount, no
    environment, tcpdump itself as the entrypoint with a fixed argument list: no shell is involved"""
    return ["run", "-d", "--network", "container:" + holder, "--cap-drop", "ALL", "--cap-add", "NET_RAW",
            "--cap-add", "SETUID", "--cap-add", "SETGID", "--read-only", "--security-opt", "no-new-privileges",
            "--entrypoint", "/usr/bin/tcpdump", image] + CAPTURE_ARGS


def sidecar_cause(docker, cid):
    """": <the sidecar's last output line>" so a sidecar that dies at start says why; empty when there is none"""
    try:
        lines = [x.strip() for x in capture_logs(docker, cid, 65536)[0].splitlines() if x.strip()]
    except Exception:
        return ""
    return ": " + lines[-1][:200] if lines else ""


def start_capture(docker, image, holder, ready_seconds=CAPTURE_READY_SECONDS):
    """-> (container id or None, reason or None): the sidecar is listening (tcpdump printed its header) before this
    returns"""
    try:
        p = docker.call(*capture_command(image, holder))
    except Exception:
        return None, "the capture sidecar could not be started (docker failed)"
    cid = p.stdout.strip()
    if p.returncode != 0 or not cid or len(cid.split()) != 1:
        return None, "the capture sidecar could not be started"
    deadline = time.time() + ready_seconds
    while True:
        try:
            if not docker.running(cid):
                return cid, "the capture sidecar exited at start" + sidecar_cause(docker, cid)
            text, _ = capture_logs(docker, cid, 65536)
            if "listening on " in text:
                return cid, None
        except Exception:
            pass
        if time.time() >= deadline:
            return cid, "the capture sidecar was not listening after %d seconds" % ready_seconds
        time.sleep(0.3)


def no_capture(reason):
    return {"names": set(), "addrs": set(), "uncorrelated": set(), "reason": reason}


def stop_capture(docker, cid, started_reason):
    """-> {"names", "addrs", "reason"}: the sidecar is asked to stop (tcpdump prints its summary), its log is read and
    parsed. Every way this can fail is a reason, never silence"""
    if cid is None:
        return no_capture(started_reason or "the capture did not run")
    try:
        alive = docker.running(cid)
    except Exception:
        return no_capture("the capture sidecar could not be inspected when the persona ended")
    stop_why = None
    try:
        sp = docker.call("stop", "-t", "5", cid, timeout=60)
        if sp.returncode != 0:
            stop_why = "the capture sidecar could not be stopped cleanly (docker stop exited %d)" % sp.returncode
    except Exception:
        stop_why = "the capture sidecar could not be stopped cleanly (docker stop failed)"
    try:
        text, hit = capture_logs(docker, cid)
    except Exception:
        return no_capture(stop_why or "the capture output could not be read")
    r = parse_capture(text, hit)
    if stop_why:
        r["reason"] = stop_why + (" (%s)" % r["reason"] if r["reason"] else "")
    elif started_reason and not r["reason"]:
        r["reason"] = started_reason
    elif not alive and not r["reason"]:
        r["reason"] = "the capture sidecar exited before the persona ended"
    elif not alive:
        r["reason"] = "the capture sidecar exited before the persona ended (%s)" % r["reason"]
    return r


def merge_capture(old, new):
    """the union of two observations of the same persona: contacted destinations, names and member addresses are united,
    and EVERY failure reason is kept (incomplete stays incomplete)"""
    out = {k: set(old.get(k) or ()) | set(new.get(k) or ()) for k in ("names", "addrs", "uncorrelated", "members")}
    reasons = []
    for r in (old.get("reason"), new.get("reason")):
        if r and r not in reasons:
            reasons.append(r)
    out["reason"] = "; ".join(reasons) if reasons else None
    return out


def recapture(captures, persona, docker, cid, why):
    """the exceptional path's stop/read retry: with no capture yet it is the capture; with a COMPLETE one nothing is
    done (no second docker stop); with an INCOMPLETE one the retry is
    merged into it, never discarded"""
    have = captures.get(persona)
    if have is None:
        captures[persona] = stop_capture(docker, cid, why)
    elif have.get("reason"):
        captures[persona] = merge_capture(have, stop_capture(docker, cid, why))


def member_addresses(docker, names):
    """-> the set of addresses the persona's own network members (its endpoint, its tool containers, its kind node) hold
    on its network, or None when they cannot be read. Read while the
    members exist (before the teardown). A connection to one of them is the persona using its own tools, not a contact
    with the outside"""
    names = [n for n in names if n]
    if not names:
        return set()
    try:
        addresses = "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.GlobalIPv6Address}} {{end}}"
        p = docker.call("inspect", "-f", addresses, *names)
    except Exception:
        return None
    if p.returncode != 0:
        return None
    return {_norm(t) for t in p.stdout.split()}          # IPv4 and IPv6 (an empty field is no token)


class Docker:
    def __init__(self, cmd):
        self.cmd = cmd

    def call(self, *args, timeout=120):
        return subprocess.run(self.cmd + list(args), capture_output=True, text=True, timeout=timeout, env=clean_env())

    def start(self, ref, port_map=None, env=None, tail=(), net=None, alias=None):
        """`run -d [--network NET --network-alias ALIAS] [-e FIXED] [-p 127.0.0.1:H:C] REF`: the only shapes the driver
        ever builds"""
        args = ["run", "-d"]
        if net:
            args += ["--network", net, "--network-alias", alias]
        if env:
            args += ["-e", env]
        if port_map:
            args += ["-p", "127.0.0.1:%d:%d" % port_map]
        p = self.call(*args, ref, *tail)
        cid = p.stdout.strip()
        if p.returncode != 0 or not cid or len(cid.split()) != 1:
            raise RuntimeError("could not start a container")
        return cid

    def network_create(self, name, label):
        return self.call("network", "create", "--label", label, name).returncode == 0

    def network_remove(self, name):
        """True when the network is gone; a failing `docker network rm` is a failed teardown"""
        try:
            return self.call("network", "rm", name).returncode == 0
        except Exception:
            return False

    def running(self, cid):
        p = self.call("inspect", "-f", "{{.State.Running}}", cid)
        return p.returncode == 0 and p.stdout.strip() == "true"

    def remove(self, cids):
        """True when every container is gone (nothing to remove counts); a failing `docker rm` is a failed teardown,
        never ignored"""
        if not cids:
            return True
        try:
            return self.call("rm", "-f", *cids).returncode == 0
        except Exception:
            return False


def http_ready(url, strict=False):
    try:
        urllib.request.urlopen(url, timeout=2)
        return True
    except urllib.error.HTTPError as e:
        return False if strict else e.code < 500
    except Exception:
        return False


def wait_ready(docker, cid, url, timeout, strict=False):
    """running AND answering; a container that stops is a failure at once"""
    deadline = time.time() + timeout
    while True:
        if not docker.running(cid):
            raise RuntimeError("a container is not running")
        if url is None or http_ready(url, strict):
            return
        if time.time() >= deadline:
            raise RuntimeError("a container never answered on its endpoint")
        time.sleep(0.5)


def open_modes(sandbox):
    """the container runs as another uid: the sandbox and everything in it is readable and traversable by all"""
    for d, dirs, fs in os.walk(sandbox):
        os.chmod(d, 0o777)
        for f in fs:
            os.chmod(os.path.join(d, f), 0o644)


def read_docs(repo):
    """{relative name: bytes} for README.md and top-level docs/*.md; symlinks, dotfiles, subdirectories, other types are
    never read"""
    files = {}
    data = read_regular(os.path.join(repo, "README.md"))
    if data is None:
        return None
    files["README.md"] = data
    d = os.path.join(repo, "docs")
    if os.path.isdir(d) and not os.path.islink(d):
        for name in sorted(os.listdir(d)):
            if name.startswith(".") or not name.endswith(".md") or name in DOCS_EXCLUDE:
                continue
            b = read_regular(os.path.join(d, name))
            if b is not None:
                files["docs/" + name] = b
    return files


def read_regular(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            return None
        return fh.read()


def validate_answer(text):
    try:
        a = json.loads(text)
    except ValueError:
        raise ValueError("the answer is not JSON")
    fields = sorted(k for k in a if k not in ("commands", "actions")) if isinstance(a, dict) else None
    if fields != ["findings", "tokens", "transcript"]:
        raise ValueError("the answer does not have exactly findings, tokens and transcript")
    if "commands" in a and not (isinstance(a["commands"], list) and all(isinstance(c, str) for c in a["commands"])):
        raise ValueError("commands is not a list of strings")
    if "actions" in a:
        acts = a["actions"]
        if not (isinstance(acts, list) and len(acts) == len(a.get("commands", [])) and all(
                isinstance(x, dict) and sorted(x) == ["argv", "exit", "tool"] and isinstance(x["tool"], str)
                and isinstance(x["argv"], list) and all(isinstance(t, str) for t in x["argv"])
                and isinstance(x["exit"], int) and not isinstance(x["exit"], bool) for x in acts)):
            raise ValueError("actions is not a list of {tool, argv, exit} matching commands")
    if isinstance(a["tokens"], bool) or not isinstance(a["tokens"], int) or a["tokens"] < 0:
        raise ValueError("tokens is not a non-negative integer")
    if not isinstance(a["transcript"], str):
        raise ValueError("transcript is not a string")
    fs = a["findings"]
    if not isinstance(fs, list):
        raise ValueError("findings is not a list")
    for f in fs:
        if (not isinstance(f, dict) or not isinstance(f.get("text"), str) or not f["text"].strip()
                or not ((f.get("kind") == "info" and sorted(f) == ["kind", "text"])
                        or (f.get("kind") in ("break", "tried") and sorted(f) == ["case", "kind", "text"]
                            and type(f["case"]) is int and f["case"] in (1, 2, 3)))):
            raise ValueError("a finding is not a break with its case or info")
    return a


UNSETTLED = object()  # the window could not be closed: a connection stayed open or the counter never settled


def free_port():
    """a host port nothing listens on right now (the persona's own container is published there)"""
    import socket
    with socket.socket() as sk:
        sk.bind(("127.0.0.1", 0))
        return sk.getsockname()[1]


def settled(ep, quiet_for=SETTLE_QUIET, ceiling=SETTLE_MAX):
    """read the endpoint's counter only once it has settled: the real server counts AFTER its handler returns, so the
    total must have been UNCHANGED for `quiet_for` seconds
    (a change restarts the interval), within `ceiling`. -> the total, None when /metrics cannot be read, UNSETTLED when
    the ceiling was hit."""
    v = scrape(ep)
    if v is None:
        return None
    t0 = quiet = time.time()
    while True:
        if time.time() - quiet >= quiet_for:
            return v
        if time.time() - t0 >= ceiling:
            return UNSETTLED
        time.sleep(0.2)
        w = scrape(ep)
        if w is None:
            return None
        if w != v:
            v, quiet = w, time.time()


def cleanup(docker, label, sandbox, image):
    """files a tool image created as another uid cannot be removed by the runner: empty the mount from inside, as root.
    -> False when that failed"""
    try:
        return docker.call("run", "--rm", "--network", "none", "--user", "0:0", "--label", label,
                           "-v", "%s:/work" % sandbox, "-w", "/work", image,
                           "sh", "-c", "rm -rf /work/* /work/.[!.]* /work/..?*", timeout=300).returncode == 0
    except Exception:
        return False


def sweep(docker, label):
    """remove every container that carries the persona's label. -> False when the daemon could not list or remove them:
    a survivor may still be sending traffic"""
    try:
        p = docker.call("ps", "-aq", "--filter", "label=" + label)
        if p.returncode != 0:
            return False
        ids = p.stdout.split()
        return docker.remove(ids)
    except Exception:
        return False


def scrub(text, secrets):
    for v in secrets:
        if v:
            text = text.replace(v, "[scrubbed]")
    for r in CRED_RES:
        text = r.sub("[scrubbed]", text)
    return text


def descendants(root):
    q = subprocess.run(["ps", "-A", "-o", "pid=,ppid="], capture_output=True, text=True).stdout.split()
    kids = {}
    for pid, ppid in zip(q[::2], q[1::2]):
        kids.setdefault(int(ppid), []).append(int(pid))
    out, todo = [], [root]
    while todo:
        for c in kids.get(todo.pop(), []):
            out.append(c); todo.append(c)
    return out


TRANSCRIPT_KEEP_HEAD = 200000        # above the cap only: the first 200000 and the last 800000 characters
TRANSCRIPT_KEEP_TAIL = 800000


def file_chunks(path, secrets):
    """the persisted transcript as scrubbed text pieces: WHOLE up to TRANSCRIPT_CAP (streamed in pieces cut at line
    ends), else the first and last parts with an explicit
    marker of how many characters were omitted"""
    try:
        size = os.path.getsize(path)
        fh = open(path, "rb")
    except (OSError, TypeError):
        return
    with fh:
        if size > TRANSCRIPT_CAP:
            head = fh.read(TRANSCRIPT_KEEP_HEAD)
            fh.seek(size - TRANSCRIPT_KEEP_TAIL)
            tail = fh.read(TRANSCRIPT_KEEP_TAIL)
            yield scrub(head.decode("utf-8", "replace"), secrets)
            yield "\n[... %d characters omitted ...]\n" % (size - TRANSCRIPT_KEEP_HEAD - TRANSCRIPT_KEEP_TAIL)
            yield scrub(tail.decode("utf-8", "replace"), secrets)
            return
        carry = b""
        while True:
            blob = fh.read(262144)
            if not blob:
                break
            blob = carry + blob
            cut = blob.rfind(b"\n") + 1
            if cut == 0 and len(blob) < 1048576:  # a single enormous line is cut after a megabyte
                carry = blob
                continue
            cut = cut or len(blob)
            carry = blob[cut:]
            yield scrub(blob[:cut].decode("utf-8", "replace"), secrets)
        if carry:
            yield scrub(carry.decode("utf-8", "replace"), secrets)


def transcript_chunks(transcript, secrets):
    if isinstance(transcript, TranscriptFile):
        yield scrub(transcript.prefix, secrets)
        yield from file_chunks(transcript.path, secrets)
        if transcript.journal:  # a command only the journal recorded must be in the payload
            yield "\n=== ACTION JOURNAL ===\n"
            yield from file_chunks(transcript.journal, secrets)
    else:
        for i in range(0, len(transcript), 262144):
            yield scrub(transcript[i:i + 262144], secrets)


def kill_group(p):
    """everything the agent left in its own session goes with it (work started in other sessions is found from its
    descendants first)"""
    for pid in descendants(p.pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def provider_reason(err):
    """": <ClassName> HTTP <3 digits or none>" from the provider's failure, or "". The agent's stderr starts with the
    transcript, so only its LAST line that begins "persona-uat-agent: "
    is read (the agent's own failure line, written after the transcript; bin/persona-uat-provider.py begins the
    provider's output with the marker); a line of another shape adds nothing."""
    all_lines = err.split("\n")
    lines = [l for l in all_lines if l.startswith("persona-uat-agent: ")]
    if not lines or not lines[-1].startswith("persona-uat-agent: the provider failed (exit "):
        return ""
    line = lines[-1]
    parts = line.partition("): persona-uat-provider-reason: ")[2].split(" ")
    if (len(parts) == 3 and parts[0].isascii() and parts[0].isidentifier() and parts[1] == "HTTP"
            and (parts[2] == "none" or (parts[2].isascii() and parts[2].isdigit() and len(parts[2]) == 3))):
        rest = all_lines[len(all_lines) - all_lines[::-1].index(line):][:1]
        if rest and rest[0].startswith("persona-uat-provider-detail: "):
            after = all_lines[len(all_lines) - all_lines[::-1].index(line) + 1:][:1]
            said = ""
            if after and after[0].startswith("persona-uat-provider-message: "):
                said = " message=" + after[0].partition(": ")[2][:200]
            return ": " + " ".join(parts) + " " + rest[0].partition(": ")[2][:200] + said
        return ": " + " ".join(parts)
    return ""


def agent_cause(err):
    """": <cause>" from the agent's LAST "persona-uat-agent: " stderr line (written after the transcript, so transcript
    text cannot forge it), or "". The cause is that line's text up to its
    first ": " (what follows can hold docker stderr, a path or an exception message), 100 printable ASCII characters at
    most. A provider's own fixed-message exit
    ("the provider failed (exit N): persona-uat-provider: <msg>") also gives its msg, cut the same way."""
    lines = [l for l in err.split("\n") if l.startswith("persona-uat-agent: ")]
    if not lines:
        return ""
    text = lines[-1][len("persona-uat-agent: "):]
    head, _, rest = text.partition(": ")
    head = head[:100]
    if head.startswith("the provider failed (exit ") and rest.startswith("persona-uat-provider: "):
        msg = rest[len("persona-uat-provider: "):]
        fixed, paren, shape = msg.partition(" (")  # the shape in parentheses is what tells
        head += ": " + (fixed[:60] + paren + shape[:300] if paren else msg[:100])
    return ": " + head if head and head.isascii() and head.isprintable() else ""


def run_agent(agent_cmd, agent_args, request, sandbox, timeout, tfile=None, jfile=None):
    """-> (answer or None, transcript (text or a TranscriptFile), failure reason or None). The agent's stderr is kept
    for the encrypted transcript only; the actions it completed
    before a timeout or a failure come from its streamed transcript file. Whatever the agent left running is killed on
    EVERY exit: its window must end with nothing of it alive."""
    p = subprocess.Popen(agent_cmd + agent_args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, cwd=sandbox, env=clean_env(MODEL_ENV_PREFIX), text=True,
                         errors="replace", start_new_session=True)
    try:
        try:
            out, err = p.communicate(json.dumps(request), timeout=timeout)
        except subprocess.TimeoutExpired:
            kill_group(p)
            out, err = p.communicate()
            lost = TranscriptFile("agent timed out after %ss\n%s\n" % (timeout, (err or "")[-200000:]), tfile, jfile)
            return None, lost, "timed out after %ss" % timeout
    finally:
        kill_group(p)          # on EVERY exit, whatever communicate() raised
    if p.returncode != 0:
        why = "the agent failed (exit %d)" % p.returncode
        why += provider_reason(err) or agent_cause(err)
        return None, TranscriptFile("agent failed (exit %d)\n%s\n" % (p.returncode, err[-200000:]), tfile, jfile), why
    try:
        return validate_answer(out), None, None
    except ValueError as e:
        refused = TranscriptFile("the agent's answer was refused: %s\n%s\n" % (e, err[-200000:]), tfile, jfile)
        return None, refused, "the agent's answer is outside the contract (%s)" % e


def absolutize(tokens):
    """a relative script path (not the interpreter) is made absolute: the agent runs with its cwd in the sandbox"""
    out = tokens[:1]
    for t in tokens[1:]:
        out.append(os.path.abspath(t) if not os.path.isabs(t) and not t.startswith("-") and os.path.isfile(t) else t)
    return out


def stderr_suffix(err):
    lines = [l.strip() for l in err.split("\n") if l.strip()]
    line = lines[-1][:200] if lines else ""
    return ": " + line if line.isascii() and line.isprintable() and line else ""


def host_run(argv, stdin=None, timeout=300):
    return subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout, env=clean_env())


class Cluster:
    """kind via the job's binary; the admin kubeconfig stays in a private directory of the driver"""
    leaked = False  # a cluster that failed to delete may exist: later windows are not attributable

    def __init__(self, image, timeout=300):
        self.deleted = False
        self.dir = tempfile.mkdtemp(prefix="persona-uat-kube-")
        self.kc = os.path.join(self.dir, "admin.kubeconfig")
        try:
            self._create(image, timeout)
        except BaseException:
            self.delete()
            raise

    def _create(self, image, timeout):
        try:
            create = ["kind", "create", "cluster", "--image", image, "--name", KIND_NAME, "--kubeconfig", self.kc]
            p = host_run(create, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise RuntimeError("kind create cluster timed out")
        if p.returncode != 0:
            raise RuntimeError("kind create cluster failed")
        admin = open(self.kc).read()
        m = re.search(r"server:\s*(https://127\.0\.0\.1:(\d+))", admin)
        c = re.search(r"certificate-authority-data:\s*(\S+)", admin)
        if not m or not c:
            raise RuntimeError("the admin kubeconfig is not readable")
        self.server, self.port, self.ca = m.group(1), int(m.group(2)), c.group(1)
        self.kubectl("wait", "--for=condition=Ready", "node", "--all",
                     "--timeout=120s")  # kind create returns before the node is Ready

    def load(self, ref, timeout):
        """the node cannot reach the runner's loopback registry: skopeo copy of ref to an archive, kind load of it
        (the node then holds it under ref)"""
        arch = os.path.join(self.dir, "rc-image.tar")
        copy = ["skopeo", "copy", "--src-no-creds", "--src-tls-verify=false",
                "docker://" + ref, "docker-archive:%s:%s" % (arch, ref)]
        load = ["kind", "load", "image-archive", arch, "--name", KIND_NAME]
        try:
            for argv, what in ((copy, "skopeo copy of the image failed"), (load, "kind load of the image failed")):
                p = host_run(argv, timeout=timeout)
                if p.returncode != 0:
                    raise RuntimeError(what + stderr_suffix(p.stderr))
        except subprocess.TimeoutExpired:
            raise RuntimeError("loading the image into the cluster timed out")

    def join(self, docker, net):
        """the kind node joins the persona's network (by its own name, which the API server's certificate names), so the
        persona reaches the cluster without the host's loopback"""
        if docker.call("network", "connect", net, KIND_NODE).returncode != 0:
            raise RuntimeError("the kind node could not join the persona's network")

    def kubectl(self, *args, stdin=None):
        p = host_run(["kubectl", "--kubeconfig", self.kc] + list(args), stdin)
        if p.returncode != 0:
            raise RuntimeError("kubectl %s failed" % args[0])
        return p.stdout

    def provision(self, duration, server=None):
        rbac = "rbac.authorization.k8s.io/v1"
        meta = {"name": "persona", "namespace": PERSONA_NS}
        pod_security = {"pod-security.kubernetes.io/" + k: "restricted" for k in ("enforce", "warn", "audit")}
        ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": PERSONA_NS, "labels": pod_security}}
        sa = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta}
        write = ["get", "list", "watch", "create", "update", "patch", "delete"]
        role = {"apiVersion": rbac, "kind": "Role", "metadata": meta, "rules": [
            {"apiGroups": [""], "verbs": write,
             "resources": ["pods", "services", "configmaps", "secrets", "persistentvolumeclaims", "events"]},
            {"apiGroups": ["apps"], "resources": ["deployments", "replicasets"], "verbs": write},
            {"apiGroups": ["batch"], "resources": ["jobs"], "verbs": write},
            {"apiGroups": [""], "resources": ["pods/log"], "verbs": ["get", "list"]},
            {"apiGroups": [""], "resources": ["pods/portforward"], "verbs": ["create"]},
            {"apiGroups": ["apps"], "resources": ["deployments/scale"], "verbs": ["get", "update", "patch"]}]}
        rb = {"apiVersion": rbac, "kind": "RoleBinding", "metadata": meta,
              "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "persona"},
              "subjects": [{"kind": "ServiceAccount", "name": "persona", "namespace": PERSONA_NS}]}
        items = [ns, sa, role, rb]
        self.kubectl("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
        token = self.kubectl("create", "token", "persona", "-n", PERSONA_NS, "--duration", "%ds" % duration).strip()
        if not token:
            raise RuntimeError("no token")
        try:
            pl = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
            life = pl["exp"] - pl["iat"]
        except Exception:
            life = 0
        remaining = pl.get("exp", 0) - time.time() if life else 0
        if life < duration or remaining < duration - 60 or life > 86400:
            raise RuntimeError("the issued token is shorter-lived than a persona window")
        name = "kind-" + KIND_NAME
        cluster = {"server": server or self.server, "certificate-authority-data": self.ca}
        context = {"cluster": name, "user": "persona", "namespace": PERSONA_NS}
        return json.dumps({"apiVersion": "v1", "kind": "Config", "clusters": [{"name": name, "cluster": cluster}],
                           "users": [{"name": "persona", "user": {"token": token}}],
                           "contexts": [{"name": name, "context": context}], "current-context": name}, indent=1)

    def delete(self):
        """-> True when the cluster is gone (or never existed); a failing `kind delete cluster` is a failed teardown"""
        if self.deleted:
            return True
        self.deleted = True
        try:
            ok = host_run(["kind", "delete", "cluster", "--name", KIND_NAME]).returncode == 0
        except Exception:
            ok = False
        shutil.rmtree(self.dir, ignore_errors=True)
        if not ok:
            Cluster.leaked = True
        return ok


def sample_value(line):
    """the value of a sample line of the counter family, None for any other line"""
    if not line.startswith(METRIC):
        return None
    rest = line[len(METRIC):]
    if rest.startswith("{"):
        rest = rest.partition("}")[2]
    elif not rest[:1].isspace():
        return None
    try:
        return float(rest.split()[0])
    except (IndexError, ValueError):
        return None


def scrape(endpoint):
    """sum of every fscache_http_requests_total sample (0 when the exposition holds none), or None when /metrics cannot
    be read"""
    try:
        with urllib.request.urlopen(endpoint + "/metrics", timeout=10) as r:
            body = r.read().decode("utf-8", "replace")
    except Exception:
        return None
    total, valid = 0.0, False
    for ln in body.splitlines():
        if ln.startswith("# TYPE") or ln.startswith("# HELP"):
            valid = True
        value = sample_value(ln)
        if value is not None:
            valid = True
            total += value
    return total if valid else None


OBSERVED_LABEL = (
    "Hosts observed on the network (DNS names and connection destinations seen from the persona's own command "
    "containers while it ran; Jenkins and kind workloads run in namespaces of their own and are not seen; its "
    "public-docs hosts and its own network members are left out):")
ADDR_LABEL = "Addresses observed with no DNS name in the capture (flagged):"
NO_OBSERVED = ("No outside hosts observed from the persona's own command containers "
               "(Jenkins and kind workloads are not seen).")
COUNTER_GUARANTEE = (
    "Counter guarantee: this persona ran against its OWN fresh container of the image under test, published on a host "
    "port of its own, and its request counter "
    "was read from that container only, at its start and again at its end, each time once it had been unchanged for 3 "
    "seconds (the closing reading after its processes and "
    "action containers were removed); the container was removed afterwards, so a request of an earlier persona can "
    "only land in an earlier, removed container. If a scrape failed or the window could not be closed within 20 "
    "seconds the persona is blocking (cannot prove). Not "
    "covered: this persona's own request still being served more than 3 seconds after its connection closed (the "
    "server exposes no in-flight gauge), which "
    "can only cost this persona its own credit.")


def case1(text):
    """a finding the driver itself makes: it always blocks"""
    return {"kind": "break", "case": 1, "text": text}


def report_text(persona, verdict, findings, tokens, capped, did_not_run=None, observed=None, limits=""):
    lines = ["VERDICT: %s" % verdict, "persona: %s" % persona, ""]
    lines += ["Environment limits of this run (reported as info, never as a break): " + limits, COUNTER_GUARANTEE, ""]
    if observed is not None:  # {"names": [...], "addrs": [...], "reason": str or None}
        if observed["names"]:
            lines += ["%s %s" % (OBSERVED_LABEL, ", ".join(observed["names"]))]
        if observed["addrs"]:
            lines += ["%s %s" % (ADDR_LABEL, ", ".join(observed["addrs"]))]
        if observed["reason"]:
            lines += ["Network observation incomplete: %s" % observed["reason"]]
        elif not observed["names"] and not observed["addrs"]:
            lines += [NO_OBSERVED]
        lines += [""]
    if did_not_run:
        lines += ["This persona did not run: %s." % did_not_run, ""]
    for kind, case, title in (("break", 1, "Breaks in case 1 (blocking)"), ("break", 2, "Breaks in case 2 (blocking)"),
                              ("break", 3, "Breaks in case 3 (reported, not blocking)"),
                              ("tried", 1, "Tried in case 1"), ("tried", 2, "Tried in case 2"),
                              ("tried", 3, "Tried in case 3"), ("info", None, "Info (information only)")):
        fs = [f["text"] for f in findings if f["kind"] == kind and f.get("case") == case]
        if fs:
            lines.append(title + ":")
            lines += ["- " + t.strip() for t in fs]
            lines.append("")
    if tokens is not None:
        lines.append("tokens used: %d" % tokens)
    if capped:
        lines.append("THIS PERSONA HIT ITS TOKEN CAP: its run may be incomplete.")
    return "\n".join(lines).rstrip() + "\n"


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--previous", default="")
    ap.add_argument("--out", required=True)
    ap.add_argument("--tools", required=True)
    ap.add_argument("--docker", default="docker")
    recipient = os.path.join(os.path.dirname(os.path.abspath(__file__)), "persona-uat-recipient.pem")
    ap.add_argument("--recipient", default=recipient)
    ap.add_argument("--agent", required=True)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--ready-timeout", type=int, default=120)
    ap.add_argument("--agent-timeout", type=int, default=3600)
    ap.add_argument("--job-budget", type=float, default=JOB_BUDGET,
                    help="seconds of the job's time the personas may use in all; each agent timeout is cut from "
                         "what is left")
    ap.add_argument("--evaluator-seconds", type=float, default=EVALUATOR_SECONDS,
                    help="the most the readme evaluator persona may use (ten minutes by default)")
    ap.add_argument("--min-persona-seconds", type=float, default=MIN_PERSONA_SECONDS,
                    help="a persona that cannot be given this long is blocking (cannot prove) and not run")
    ap.add_argument("--settle-quiet", type=float, default=SETTLE_QUIET,
                    help="seconds of an unchanged counter before a window closes")
    ap.add_argument("--settle-max", type=float, default=SETTLE_MAX,
                    help="ceiling for that wait: a counter that never settles blocks the persona")
    try:
        return ap.parse_args()
    except SystemExit as e:
        raise SystemExit(2 if e.code else 0)


def configure(a):
    model = os.environ.get("PERSONA_UAT_MODEL")
    if not model:
        raise Refuse("PERSONA_UAT_MODEL is not set (the owner sets the model; there is no default)")
    raw = os.environ.get("PERSONA_UAT_TOKEN_BUDGET", "")
    if raw == "":
        budget = DEFAULT_BUDGET
    elif re.fullmatch(r"[0-9]+", raw) and int(raw) > 0:
        budget = int(raw)
    else:
        raise Refuse("PERSONA_UAT_TOKEN_BUDGET must be a positive integer (got %r)" % raw)
    if not DIGEST_REF.match(a.image):
        raise Refuse("--image must be pinned by a full sha256 digest")
    try:
        tools = json.load(open(a.tools))
    except (OSError, ValueError):
        raise Refuse("--tools is not readable JSON")
    if not isinstance(tools, dict) or sorted(tools) != sorted(TOOL_KEYS):
        raise Refuse("--tools must hold exactly %s" % ", ".join(TOOL_KEYS))
    for k in TOOL_KEYS:
        if not isinstance(tools[k], str) or not DIGEST_REF.match(tools[k]):
            raise Refuse("the tool %s is not pinned by a full sha256 digest" % k)
    if not 1 <= a.port <= 65533:
        raise Refuse("--port is out of range")
    try:
        cert = open(a.recipient).read()
    except OSError:
        raise Refuse("--recipient is not readable")
    if "PRIVATE KEY" in cert or "BEGIN CERTIFICATE" not in cert:
        raise Refuse("--recipient is not a certificate (a private key is never accepted)")
    return model, budget, tools


TD = "teardown failed: window not attributable"
STATE = {}  # what the last-resort handler needs to write the reports: filled by Run as soon as it is known


def previous_release(tag):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):          # matches v1.4.7, refuses v1.5.0-rc1
        raise Refuse("--previous is not a release tag vX.Y.Z (the latest published release)")
    return tag


def _identity_lock(path):
    """The lock the job's identity token file is renewed and removed under: an exclusive flock on FILE.lock, held until
    the returned descriptor is closed."""
    fd = os.open(path + ".lock", os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def persona_time_limit(persona, agent_timeout, evaluator_seconds, job_budget, elapsed, left):
    """The seconds one persona may use: its share of what is left of the job's budget over the personas still to run
    (itself included), never above --agent-timeout, and for the
    readme evaluator never above --evaluator-seconds either (ten minutes by default)."""
    cap = min(agent_timeout, evaluator_seconds) if persona == "readme-evaluator" else agent_timeout
    return int(min(cap, (job_budget - elapsed) / left))


def mint_identity(argv):
    """persona-uat.py --mint-identity FILE (REQ-UAT-001-AC5): ask the runner's OIDC endpoint for a fresh identity token
    for the model provider's audience and RENEW FILE with it, mode 0600,
    atomically, under FILE.lock, and only while FILE still exists. Token fetch from the Actions endpoint; no software is
    downloaded. Prints nothing. Exit 0 renewed; exit 3 FILE is gone (the job's
    cleanup ran during the fetch): nothing is written and nothing is left behind; exit 1 any failure (no endpoint
    variable, a refusal, a stalled request, a value that is empty, "null" or not
    text), FILE untouched. The job's refresher calls it in a loop (the assertion lives about five minutes, the job up to
    two hours) and stops on exit 3."""
    if len(argv) != 1:
        return 1
    path = argv[0]
    tmp = path + ".tmp"
    try:
        url, bearer = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"], os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
        timeout = float(os.environ.get("PERSONA_UAT_MINT_TIMEOUT", "20"))
        req = urllib.request.Request(url + "&audience=https://api.anthropic.com",
                                     headers={"Authorization": "bearer " + bearer})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            value = json.load(resp)["value"]
        if not isinstance(value, str) or not value or value == "null":
            return 1
        lock = _identity_lock(path)
        try:
            if not os.path.exists(path):
                return 3
            tfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.fchmod(tfd, 0o600)
                os.write(tfd, value.encode())
            finally:
                os.close(tfd)
            os.replace(tmp, path)
            return 0
        finally:
            os.close(lock)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return 1


def remove_identity(argv):
    """persona-uat.py --remove-identity FILE: the job's cleanup. Under the same lock as --mint-identity, remove FILE and
    its temporary file, then the lock file. A missing FILE is fine. Prints nothing."""
    if len(argv) != 1:
        return 1
    path = argv[0]
    try:
        lock = _identity_lock(path)
        try:
            for x in (path, path + ".tmp"):
                try:
                    os.remove(x)
                except FileNotFoundError:
                    pass
        finally:
            os.close(lock)
        try:
            os.remove(path + ".lock")
        except FileNotFoundError:
            pass
        return 0
    except Exception:
        return 1


def main():
    """the driver. Nothing but the fixed pass/fail lines (and, if something nobody expected goes wrong, the fixed line
    `driver error`) is ever printed: whatever raises is
    caught here, the encrypted reports of what is known are still written, and the run fails"""
    if sys.argv[1:2] == ["--mint-identity"]:
        return mint_identity(sys.argv[2:])
    if sys.argv[1:2] == ["--remove-identity"]:
        return remove_identity(sys.argv[2:])
    try:
        return _main()
    except SystemExit:
        raise
    except BaseException:
        sys.stderr.write("persona-uat: driver error\n")
        try:
            return last_resort()
        except BaseException:
            return 1


def last_resort():
    """every persona without a result gets an encrypted blocking report saying the driver failed; then the usual
    pass/fail lines"""
    results, out_dir, recipient = STATE.get("results"), STATE.get("out_dir"), STATE.get("recipient")
    if results is None or not out_dir or not recipient:
        return 1
    for persona in RC_PERSONAS:
        if persona in results:
            continue
        text = report_text(persona, "blocking", [case1("the driver failed before this persona could be recorded "
                                                        "(driver error)")], None, False,
                           "the driver failed (driver error)", limits=STATE["limits"])
        ok = encrypt(recipient, persona, out_dir, [text.encode(), b"\n=== TRANSCRIPT ===\ndriver error\n"])
        results[persona] = {"verdict": "blocking", "findings": [], "tokens": None, "capped": False, "encfail": not ok}
    return finish(results, out_dir) or 1


class Persona:
    """what one persona's run holds: its own network, containers, cluster, sandbox and streamed transcript"""
    def __init__(self, name):
        self.name = name
        self.label = "persona-uat=%s" % uuid.uuid4()
        self.net = "persona-uat-" + self.label.split("=", 1)[1][:8]  # internet open, never the host's
        self.holder = self.net + "-holder"
        self.img_port = free_port()  # picked before any temp file exists
        self.sandbox = tempfile.mkdtemp(prefix="persona-uat-")
        self.tdir = tempfile.mkdtemp(prefix="persona-uat-tr-")  # outside the sandbox the shells mount
        self.tfile, self.jfile = os.path.join(self.tdir, "transcript"), os.path.join(self.tdir, "journal")
        self.tool_cids, self.image_cids, self.req_tools = [], [], {}
        self.ep_cid = self.cluster = None
        self.net_made = False
        self.answer = self.transcript = None
        self.cap_cid, self.cap_why = None, "the capture did not run for this persona"

    def teardown(self, docker, image=False):
        """the persona's tool containers and its cluster are gone (and, with image=True, its OWN container of the image
        under test: that one is removed only AFTER the
        closing scrape reads its counter). -> False when one could not be removed"""
        ok = self.cluster.delete() if self.cluster else True
        ok = docker.remove(self.tool_cids) and ok
        del self.tool_cids[:]
        if image:
            ok = docker.remove(self.image_cids) and ok
            del self.image_cids[:]
            if self.net_made:
                ok = docker.network_remove(self.net) and ok  # a network with a member cannot be removed
                self.net_made = False
        return ok and not Cluster.leaked


class Run:
    """one run of the driver: the personas it covers, one after the other, and what they leave behind"""
    def __init__(self, a, model, budget, tools, previous):
        self.a, self.model, self.budget, self.tools = a, model, budget, tools
        self.rc_ref = a.image.split("@")[0] + ":" + RC_TAG
        self.on_call = RC_ON_CALL.format(previous=previous, ref=self.rc_ref)
        self.limits = env_limits(previous)
        self.classify = classify(previous)
        self.job_t0 = time.time()
        docker_cmd = shlex.split(a.docker)
        if not os.path.isabs(docker_cmd[0]) and os.path.isfile(docker_cmd[0]):
            docker_cmd[0] = os.path.abspath(docker_cmd[0])
        self.docker_cmd = docker_cmd
        self.docker = Docker(docker_cmd)
        self.agent_cmd = absolutize(shlex.split(a.agent))
        self.out_dir = os.path.abspath(a.out)
        os.makedirs(self.out_dir, exist_ok=True)
        self.secrets = [model] if len(model) >= 4 else []
        self.results = {}        # persona -> {"verdict", "findings", "tokens", "capped"}
        self.captures = {}       # persona -> the parsed capture {"names", "addrs", "uncorrelated", "members", "reason"}
        STATE.update(out_dir=self.out_dir, recipient=a.recipient, results=self.results, limits=self.limits)
        self.docs = read_docs(os.path.abspath(a.repo))
        self.started, self.sandboxes = [], []
        self.teardown_failed = False

    def docs_hosts(self, persona):
        """the hosts of the URLs in the documents the persona was given (the README alone for the evaluator)"""
        docs = self.docs or {}
        hosts = set()
        for name, data in docs.items():
            if persona == "readme-evaluator" and name != "README.md":
                continue
            for url in URL_RE.findall(data.decode("utf-8", "replace")):
                try:
                    hosts.add(urllib.parse.urlsplit(url).hostname)
                except ValueError:
                    pass
        return hosts

    def add_members(self, p):
        """the addresses of the persona's own network members, read while they still exist; unreadable = the capture is
        incomplete (they cannot be told from outside contacts)"""
        cp = self.captures[p.name]
        mem = member_addresses(self.docker, [p.ep_cid] + p.tool_cids + ([KIND_NODE] if p.cluster else []))
        if mem is None:
            cp["members"] = set()
            cp["reason"] = cp["reason"] or "the addresses of the persona's own network members could not be read"
        else:
            cp["members"] = mem

    def observed_for(self, persona):
        """the network list of a persona's report: its capture minus the hosts of the docs it was given and the
        persona's own network members. A persona with no capture on record says so"""
        cp = self.captures.get(persona) or no_capture("the capture did not run for this persona")
        members = cp.get("members") or set()
        unc = cp.get("uncorrelated") or set()
        known = self.docs_hosts(persona) | set(MEMBER_NAMES) | {"localhost"}  # a registry or github.com is reported
        names = sorted(n if len(n) <= 253 else n[:60] + "... (over-long name)" for n in cp["names"] if n not in known)
        addrs = sorted(x + (" (answered by DNS without a captured query)" if x in unc else "")
                       for x in cp["addrs"] if x not in members)
        return {"names": names, "addrs": addrs, "reason": cp["reason"]}

    def record(self, persona, answer, transcript, did_not_run=None, proven=True, extra_blocking=None):
        """the persona's encrypted report and the one pass/fail line. Every step is exception-safe INSIDE this path:
        whatever fails here costs this persona a 'driver error'
        report, never a traceback and never an unwritten report"""
        try:
            self._record(persona, answer, transcript, did_not_run, proven, extra_blocking)
        except Exception:
            text = report_text(persona, "blocking", [case1("the driver failed while recording this "
                                                            "persona (driver error)")], None, False,
                               "the driver failed while recording (driver error)", limits=self.limits)
            try:        # the evidence collected so far still goes into the encrypted payload
                ok = self.seal(persona, text, transcript or "")
            except Exception:
                ok = False
            if not ok:
                ok = encrypt(self.a.recipient, persona, self.out_dir,
                             [text.encode(), b"\n=== TRANSCRIPT ===\ndriver error\n"])
            self.results[persona] = {"verdict": "blocking", "findings": [], "tokens": None, "capped": False,
                                     "encfail": not ok}
            self.say_fail(persona, "the driver failed while recording (driver error)")
            sys.stderr.write("persona-uat: %s: fail\n" % persona)

    def seal(self, persona, text, transcript):
        """the report, then the transcript, encrypted to the persona's file"""
        chunks = (c.encode("utf-8", "replace") for c in transcript_chunks(transcript, self.secrets))
        report = [text.encode("utf-8", "replace"), b"\n=== TRANSCRIPT ===\n"]
        return encrypt(self.a.recipient, persona, self.out_dir, itertools.chain(report, chunks))

    def say_fail(self, persona, why):
        """the job log's one non-secret reason for a failed persona (the driver's own text, never a model-written
        finding), before its fail line"""
        sys.stderr.write("persona-uat: %s: reason: %s\n" % (persona, (why or "").strip().split("\n", 1)[0][:500]))

    def _record(self, persona, answer, transcript, did_not_run, proven, extra_blocking):
        if answer:
            findings, tokens = list(answer["findings"]), answer["tokens"]
            if extra_blocking:
                findings.append(case1(extra_blocking))
            elif not proven:
                # no proof of exercising the RC image blocks the persona whatever else it reported (friction stays
                # information, and stays in the report)
                findings.append(case1(
                    "the persona did not exercise the image under test: the endpoint was never exercised "
                    "(its request counter did not move during this persona's run)"))
            capped = tokens >= self.budget
            verdict = ("blocking" if any(f["kind"] == "break" and f["case"] in (1, 2) for f in findings) else
                       "reported" if any(f["kind"] == "break" for f in findings) else
                       "info" if any(f["kind"] == "info" for f in findings) else "pass")
            text = report_text(persona, verdict, findings, tokens, capped,
                               observed=self.observed_for(persona), limits=self.limits)
        else:       # fail closed: whatever is not exactly the contract is a blocking persona that did not run
            findings = [case1("%s did not run: %s" % (persona, did_not_run))]
            tokens, capped, verdict = None, False, "blocking"
            text = report_text(persona, verdict, findings, None, False, did_not_run,
                               observed=self.observed_for(persona), limits=self.limits)
        ok = self.seal(persona, text, transcript)
        if not ok:          # no readable fallback: the persona fails closed and nothing plaintext exists
            findings = [case1("the report could not be encrypted")]
            verdict = "blocking"
        self.results[persona] = {"verdict": verdict, "findings": findings, "tokens": tokens, "capped": capped,
                                 "encfail": not ok}
        if verdict == "blocking":
            self.say_fail(persona, did_not_run if not answer else "a blocking finding (see the encrypted report)")
        sys.stderr.write("persona-uat: %s: %s\n" % (persona, "fail" if verdict == "blocking" else "pass"))

    def all_did_not_run(self, reason):
        for persona in RC_PERSONAS:
            if persona not in self.results:
                self.record(persona, None, "did not run: %s\n" % reason, reason)

    def go(self):
        try:
            if self.docs is None:
                self.all_did_not_run("the public README.md is missing")
                finish(self.results, self.out_dir)
                return 3
            for persona in RC_PERSONAS:
                if persona not in self.results:
                    self.run_persona(persona)
        finally:
            self.clear_away()
        return finish(self.results, self.out_dir)

    def clear_away(self):
        self.docker.remove(self.started)  # whatever is left of the personas' containers
        for sandbox in self.sandboxes:
            for d, dirs, fs in os.walk(sandbox):
                try:
                    os.chmod(d, 0o777)
                except OSError:
                    pass
            shutil.rmtree(sandbox, ignore_errors=True)
        token_file = os.environ.get("ANTHROPIC_IDENTITY_TOKEN_FILE")  # nothing of it outlives this run
        if token_file:
            try:
                os.remove(token_file)
            except OSError:
                pass

    def run_persona(self, persona):
        a = self.a
        if self.teardown_failed:  # a survivor may still send traffic: no later window is attributable
            self.record(persona, None, "did not run: %s\n" % TD, "%s (an earlier teardown failed)" % TD)
            return
        left = len([q for q in RC_PERSONAS if q not in self.results])
        timeout = persona_time_limit(persona, a.agent_timeout, a.evaluator_seconds, a.job_budget,
                                     time.time() - self.job_t0, left)
        if timeout < min(a.min_persona_seconds, a.agent_timeout):  # a short --agent-timeout is the caller's choice
            why = ("cannot prove: the job's time budget left no time for this persona (%d seconds each, %d needed)"
                   % (max(timeout, 0), a.min_persona_seconds))
            self.record(persona, None, "did not run: %s\n" % why, why)
            return
        p = Persona(persona)
        self.sandboxes.append(p.sandbox)
        try:
            token_seconds = min(86400, max(3600, timeout + TOKEN_MARGIN))  # the kubeconfig token outlives the window
            if self.bring_up(p, token_seconds):
                self.run_window(p, timeout)
        except BaseException:
            self.abort(p)
            raise
        finally:
            if not p.teardown(self.docker, image=True):
                self.teardown_failed = True
            shutil.rmtree(p.tdir, ignore_errors=True)

    def bring_up(self, p, token_seconds):
        """the persona's sandbox, network, endpoint and tools. -> False when it could not be brought up (its report is
        written)"""
        files = {"README.md": self.docs["README.md"]} if p.name == "readme-evaluator" else self.docs
        for name, data in files.items():
            dest = os.path.join(p.sandbox, name)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(data)
        open_modes(p.sandbox)
        starts = (("the image under test", lambda: self.start_endpoint(p)),
                  ("a tool container", lambda: self.start_tools(p, token_seconds)))
        for what, start in starts:
            try:
                start()
            except Exception as e:
                reason = "%s did not start or answer (%s)" % (what, e)
                if not p.teardown(self.docker, image=True):
                    self.teardown_failed = True
                    reason += "; " + TD
                self.record(p.name, None, "did not run: %s\n" % reason, reason)
                return False
        if not self.docker.running(p.ep_cid):
            self.record(p.name, None, "did not run: the image under test stopped\n", "the image under test stopped")
            return False
        return True

    def start_endpoint(self, p):
        docker = self.docker
        if not docker.network_create(p.net, p.label):
            raise RuntimeError("the persona's network could not be created")
        p.net_made = True
        hp = docker.call(*holder_command(p.net, self.tools["shell"]))
        if hp.returncode != 0 or len(hp.stdout.split()) != 1:
            raise RuntimeError("the persona's network holder could not be started")
        holder_cid = hp.stdout.strip()
        p.image_cids.append(holder_cid)
        self.started.append(holder_cid)
        if not docker.running(holder_cid):
            raise RuntimeError("the persona's network holder is not running")
        p.ep_cid = docker.start(self.a.image, (p.img_port, 8080), env=ENDPOINT_ENV, net=p.net, alias="endpoint")
        p.image_cids.append(p.ep_cid)
        self.started.append(p.ep_cid)
        wait_ready(docker, p.ep_cid, "http://127.0.0.1:%d" % p.img_port, self.a.ready_timeout)

    def start_tools(self, p, token_seconds):
        a, docker, tools = self.a, self.docker, self.tools
        for tool in TOOLS_FOR.get(p.name, ()):
            if tool == "jenkins":
                port = a.port + TOOL_PORT[tool]
                cid = docker.start(tools[tool], (port, 8080), env=JENKINS_ENV, net=p.net, alias="jenkins")
                p.tool_cids.append(cid)
                wait_ready(docker, cid, "http://127.0.0.1:%d" % port, a.ready_timeout, strict=True)
                p.req_tools[tool] = {"container": cid, "endpoint": "http://jenkins:8080"}
            elif tool == "gitlab-runner":
                port = a.port + TOOL_PORT[tool]
                cid = docker.start(tools[tool], (port, 9252), tail=("run", "--listen-address=0.0.0.0:9252"),
                                   net=p.net, alias="gitlab-runner")
                p.tool_cids.append(cid)
                wait_ready(docker, cid, "http://127.0.0.1:%d/metrics" % port, a.ready_timeout)
                p.req_tools[tool] = {"container": cid, "endpoint": "http://gitlab-runner:9252"}
            else:
                p.cluster = Cluster(tools[tool], timeout=max(a.ready_timeout * 2, 3))
                p.cluster.load(self.rc_ref, max(a.ready_timeout * 2, 3))
                p.cluster.join(docker, p.net)
                with open(os.path.join(p.sandbox, "kubeconfig"), "w") as fh:
                    fh.write(p.cluster.provision(token_seconds, KIND_SERVER))
                open_modes(p.sandbox)
                p.req_tools[tool] = {"endpoint": KIND_SERVER, "kubeconfig": "kubeconfig", "namespace": PERSONA_NS}

    def run_window(self, p, timeout):
        a, docker, tools = self.a, self.docker, self.tools
        instructions = self.on_call if p.name == "on-call-engineer" else INSTRUCTIONS[p.name]
        request = {
            "docs_dir": p.sandbox, "endpoint": "http://endpoint:8080", "image": a.image,
            "instructions": instructions + " " + self.classify,
            "model": self.model,
            "persona": p.name, "token_budget": self.budget, "tools": p.req_tools,
        }
        docker_cmd = " ".join(shlex.quote(t) for t in self.docker_cmd)
        args = ["--docker", docker_cmd, "--tools", os.path.abspath(a.tools), "--label", p.label,
                "--network", "container:" + p.holder, "--transcript-file", p.tfile, "--journal-file", p.jfile]
        ep = "http://127.0.0.1:%d" % p.img_port
        # the sidecar listens before the persona's first command and the opening scrape, so the driver's own docker
        # work stays outside the persona's window
        p.cap_cid, p.cap_why = start_capture(docker, tools["capture"], p.holder)
        if p.cap_cid:
            p.image_cids.append(p.cap_cid)  # removed after the closing scrape; a failed removal is a failed teardown
            self.started.append(p.cap_cid)
        before = settled(ep, a.settle_quiet, a.settle_max)  # settled too: probes count after their response
        if before is UNSETTLED:
            before = None
        token_file = os.environ.get("ANTHROPIC_IDENTITY_TOKEN_FILE")
        # the provider refuses a second exchange of a token, so each persona mints its own; after a failed mint (exit 1)
        # the persona would start on the last persona's token and fail as jti_reused
        if token_file and mint_identity([token_file]) == 1:
            p.answer, p.transcript = None, ""
            why = "the identity token could not be minted for this persona, so its agent was not started"
        else:
            p.answer, p.transcript, why = run_agent(self.agent_cmd, args, request, p.sandbox, timeout,
                                                    p.tfile, p.jfile)
        # the window is closed BEHIND everything of this persona: its action containers are swept first, then the
        # sidecar is stopped (so its log holds all of it), then its tool containers and cluster are removed, and only
        # then is the counter read, once it has been unchanged for the quiet interval
        swept = sweep(docker, p.label)
        self.captures[p.name] = stop_capture(docker, p.cap_cid, p.cap_why)
        self.add_members(p)
        tools_gone = p.teardown(docker)
        after = settled(ep, a.settle_quiet, a.settle_max)
        cleaned = cleanup(docker, p.label, p.sandbox, tools["shell"])
        tools_gone = p.teardown(docker, image=True) and tools_gone  # its container goes only after its counter was read
        if after is UNSETTLED:
            after = None
            cannot = ("cannot prove: this persona's window could not be closed (a connection to its container stayed "
                      "open or its request counter kept changing for %d seconds)" % a.settle_max)
        elif before is None or after is None:
            cannot = ("cannot prove: the request counter of this persona's container could not be read "
                      "(the opening or the closing scrape failed)")
        else:
            cannot = None
        answer = p.answer
        if not (swept and tools_gone and cleaned):
            self.teardown_failed = True
            transcript = p.transcript if answer is None else answer["transcript"]
            self.record(p.name, None, transcript or "", TD if answer is not None else TD + "; " + why)
        elif cannot and answer is not None:
            self.record(p.name, answer, answer["transcript"], proven=False, extra_blocking=cannot)
        elif cannot:
            self.record(p.name, None, p.transcript, cannot, proven=False)
        elif answer is None:
            self.record(p.name, None, p.transcript, why)
        else:
            self.record(p.name, answer, answer["transcript"], proven=after - before > 0)

    def abort(self, p):
        """ANY failure of the driver while this persona ran: the window's work is undone as on the normal path, then
        the evidence collected so far (the answer, its transcript, the journal) is written, encrypted; then the run
        fails"""
        docker = self.docker
        members_unread = p.name in self.captures and not self.captures[p.name].get("members")
        for undo in (lambda: sweep(docker, p.label),
                     lambda: recapture(self.captures, p.name, docker, p.cap_cid, p.cap_why),
                     lambda: self.add_members(p) if members_unread else None,
                     lambda: cleanup(docker, p.label, p.sandbox, self.tools["shell"])):
            try:
                undo()
            except BaseException:
                pass
        try:
            if p.name not in self.results:
                failed = "the driver failed while this persona ran (driver error)"
                if isinstance(p.transcript, TranscriptFile):
                    prefix = failed + "\n" + p.transcript.prefix
                else:
                    prefix = failed + "\n" + (p.transcript or (p.answer["transcript"] if p.answer else "")) + "\n"
                self.record(p.name, None, TranscriptFile(prefix, p.tfile, p.jfile), failed)
        except BaseException:
            pass


def _main():
    a = parse_args()
    try:
        model, budget, tools = configure(a)
        previous = previous_release(a.previous)
    except Refuse as e:
        log("refused: %s" % e)
        return 2
    return Run(a, model, budget, tools, previous).go()


def finish(results, out_dir=None):
    blocking = [p for p in RC_PERSONAS if results[p]["verdict"] == "blocking"]
    enc_failed = [p for p in RC_PERSONAS if results[p].get("encfail")]
    if out_dir is not None:
        publish_artifacts(out_dir, not enc_failed)
    line = "persona-uat: overall: %s\n" % ("fail" if blocking else "pass")
    sys.stderr.write(line)
    summ = os.environ.get("GITHUB_STEP_SUMMARY")
    if summ:
        with open(summ, "a") as fh:
            for p in RC_PERSONAS:
                fh.write("persona-uat: %s: %s\n" % (p, "fail" if results[p]["verdict"] == "blocking" else "pass"))
            fh.write(line)
    return 1 if blocking else 0


STAGE = []        # destination paths written so far: one failure and every one of them (and the failed one) is removed


def encrypt(recipient, persona, out_dir, chunks):
    """openssl cms -encrypt reading the payload from STDIN, chunk by chunk (a transcript of many megabytes is never held
    twice, and no plaintext file is written); the
    ciphertext goes to <out>/<persona>.cms. -> False on any failure (the caller removes every artifact)"""
    dest = os.path.join(out_dir, persona + ".cms")
    STAGE.append(dest)
    try:
        p = subprocess.Popen(["openssl", "cms", "-encrypt", "-aes-256-cbc", "-binary", "-outform", "DER",
                              "-recip", recipient, "-out", dest],
                             stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env=clean_env())
        try:
            for c in chunks:
                p.stdin.write(c)
            p.stdin.close()
        except (BrokenPipeError, OSError):
            pass
        p.wait(timeout=600)
    except Exception:
        try:
            p.kill()
        except Exception:
            pass
        return False
    return p.returncode == 0 and os.path.isfile(dest) and os.path.getsize(dest) > 0


def publish_artifacts(out_dir, ok):
    if not ok:
        for d in STAGE:
            try:
                os.remove(d)
            except OSError:
                pass
    STAGE.clear()


if __name__ == "__main__":
    sys.exit(main())
