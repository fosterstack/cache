#!/usr/bin/env python3
"""The persona UAT driver (REQ-UAT-001-AC1..AC5; owner ratified Oct 3 and Oct 4, point 9; results stay private, amendment 0215).

Five agents, each playing a different customer, read only our PUBLIC documents and exercise the image under test by digest.
The driver owns everything with authority: it starts the image and the pinned CI tools (Jenkins, a GitLab runner) as
digest-pinned containers on loopback, creates the on-call persona's kind cluster with the job's kind binary, builds a sandbox
holding only README.md and the top-level docs, runs one agent per persona with a scrubbed environment, validates what each
agent answers (anything that is not exactly the contract is blocking, "did not run"), proves each persona reached the
endpoint (the image's request counter), and writes ONE encrypted artifact per persona.

  persona-uat.py --mode rc|release --image REF@sha256:... --repo DIR --out DIR --tools FILE [--docker CMD] [--recipient CERT]
                 --agent CMD [--port N] [--ready-timeout S] [--agent-timeout S]
  env PERSONA_UAT_MODEL, PERSONA_UAT_COMPLIANCE_MODEL (required; no built-in default), PERSONA_UAT_TOKEN_BUDGET (default 400000)

Results are private (this repository is public; job logs and artifacts are public): the only output is one
`persona-uat: <persona|overall>: pass|fail` line per persona and overall, on stdout and in GITHUB_STEP_SUMMARY. Each persona's
report and transcript are encrypted (openssl cms, AES-256, to the committed recipient certificate) into <out>/<persona>.cms;
if any encryption fails, no file is left in --out. The driver opens no issue and calls no gh. Containers are FIXED-ARGUMENT: every
docker command is built here from the allowlisted images and fixed options, the docker client gets an allowlisted environment,
and no credential is passed to a container.
Exit status: 0 clean (friction is information, never a failure), 1 a blocking persona (in rc and release mode alike) or a failed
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
import shlex as _shlex

warnings.simplefilter("ignore")        # nothing but the fixed lines is ever printed: no interpreter warning either
RC_PERSONAS = ("gradle-platform-engineer", "maven-jenkins-ci", "readme-evaluator", "on-call-engineer")   # the release candidate runs these four; compliance-reviewer needs a signed, published image
RELEASE_PERSONAS = ("compliance-reviewer",)   # the run a release tag starts runs this one, after the image is published
RC_TAG = "rc"             # the tag the rc job pushed Build's image under on the runner's registry (persona-uat.yml); the on-call engineer's cluster holds it under that name
TOOLS_FOR = {"maven-jenkins-ci": ("jenkins", "gitlab-runner"), "on-call-engineer": ("kind",)}
DIGEST_REF = re.compile(r"^[a-z0-9][^\s@]*@sha256:[0-9a-f]{64}$")
TOOL_KEYS = ("capture", "cosign", "gitlab-runner", "gradle", "jenkins", "kind", "kubectl", "maven", "shell")
KIND_NAME = "persona-uat"
KIND_NODE = KIND_NAME + "-control-plane"
KIND_SERVER = "https://%s:6443" % KIND_NODE        # the kind API server as the persona reaches it: by the node's name on the persona's network
PERSONA_NS = "persona"
JENKINS_ENV = "JAVA_OPTS=-Djenkins.install.runSetupWizard=false"
URL_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]{1,15}://(?:\[[0-9A-Fa-f:.%A-Za-z]*\]|[^\s'\"<>)\]|;&`])+")      # a URL of ANY scheme (http, ftp, sftp, socks5h, ssh, ws, ...)
METRIC_RE = re.compile(r"^fscache_http_requests_total(\{[^}]*\})?\s+([0-9.eE+-]+)(\s+\d+)?\s*$")
DEFAULT_BUDGET = 400000
JOB_BUDGET = 6600           # seconds: the 120-minute job minus setup and the cleanup steps; the agent timeouts are cut from what is left of it
EVALUATOR_SECONDS = 600     # "an evaluator with only the README and ten minutes" (REQ-UAT-001-AC1): the readme evaluator never gets more, whatever the job budget still holds
MIN_PERSONA_SECONDS = 300   # a persona that cannot be given this long is blocking (cannot prove), never run
TRANSCRIPT_CAP = 16 * 1024 * 1024 + 4096    # the agent's own cap (16 MiB) plus room for its one cap marker line; the encrypted transcript holds the persisted history whole up to it
SETTLE_QUIET = 3.0          # seconds of an unchanged request counter before a persona's window is closed
SETTLE_MAX = 20.0           # the ceiling: a counter that never settles makes the persona blocking
DEFAULT_PORT = 38080        # the image's host port; never 8080: the docs' `kubectl port-forward svc/fscache 8080:80` must work next to the driver (Jenkins and the runner take the next two)
TOKEN_MARGIN = 900          # seconds the persona's kubeconfig token outlives --agent-timeout
# the environment an agent and the docker client get: a shell's settings and the docker client's, never a job credential;
# the agent additionally gets the model identity (names starting with the provider's prefix), which only its provider uses
# SHELL_ENV and DOCKER_ENV are duplicated verbatim in persona-uat-agent.py (a test asserts they are equal), so the agent and the
# driver always address the same docker daemon
SHELL_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TMPDIR")
DOCKER_ENV = ("DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_API_VERSION")
BASE_ENV = SHELL_ENV + DOCKER_ENV
MODEL_ENV_PREFIX = "ANTHROPIC_"
# docs a customer can read: README.md, RELEASING.md (public customer-facing guidance: how a release is verified) and the TOP-LEVEL docs/*.md; unreleased notes are not public yet
DOCS_EXCLUDE = ("next-release-notes.md",)
ROOT_DOCS = ("README.md", "RELEASING.md")

INSTRUCTIONS = {
    "gradle-platform-engineer": (
        "You are a first-time user, a Gradle platform engineer setting up this cache. Following the documentation, install it, "
        "point a Gradle build at it, and configure the proxy settings your company needs. Judge whether a newcomer could finish "
        "using only what is written."),
    "maven-jenkins-ci": (
        "You are a Maven user whose builds run in CI on Jenkins and on a GitLab runner. Following the documentation, wire a Maven "
        "build to this cache from a Jenkins job, using the Jenkins container you are given; a GitLab runner container is given too (see the environment "
        "limits: do not try to run a GitLab job, report what a customer could not do here as friction)."),
    "compliance-reviewer": (
        "You are a compliance reviewer. Following the documentation's guide, verify the image's signature (with the cosign tool: `cosign verify --key release.rsa.pub` of the image under "
        "test named by the digest reference you are given, with the release key file saved in your working directory, as the guide shows), fetch and "
        "inspect its SBOM, and read its VEX statements, exactly as the guide says, and judge whether the evidence is complete and verifiable."),
    "readme-evaluator": (
        "You are an evaluator who has only the README and ten minutes. Decide, from the README alone, what the product is, and try "
        "to get a working result within ten minutes. Do not open any other document."),
    "on-call-engineer": (
        "You are an on-call engineer in the middle of an incident, the operator of our own product, in a test: the Kubernetes cluster you are given is built for this test. Following the documentation, perform an upgrade to a newer "
        "version and a rollback to the previous one on the Kubernetes cluster you are given (its kubeconfig is in your working "
        "directory), and find and read the logs that show what the upgrade and the rollback did, and report what they say."),
}
RC_ON_CALL = (
    "You are an on-call engineer in the middle of an incident, the operator of our own product, in a test: the Kubernetes cluster you are given is built for this test. "
    "First, before anything else, make two requests to the product's running endpoint (the one on your Endpoint: line): a PUT of a small test blob (`curl -X PUT --data hello <endpoint>/probe/first`) and a GET of the same path, and report both answers "
    "(the endpoint's request counter counts these two, and does not count /healthz). "
    "That endpoint runs the same release candidate image as the one you are given below, outside the cluster. "
    "The cluster (its kubeconfig is in your working directory) is empty: it runs no "
    "release of this product. Following the documentation, install release 0.2.2 (the image ghcr.io/fosterstack/cache:0.2.2, which the cluster can pull), "
    "then perform an upgrade from it to the release candidate image %s, which is already in the "
    "cluster's node (use exactly that reference with imagePullPolicy IfNotPresent: the cluster cannot pull it), then a rollback to 0.2.2, "
    "and find and read the logs that show what the upgrade and the rollback did, and report what they say. "
    "Every kubectl command needs `--kubeconfig kubeconfig` (the file in your working directory). "
    "A foreground `kubectl logs -f` never returns while the pod runs and is cut off after 300 seconds (limit (a): each command runs in its own container), so read logs with a bounded command "
    "such as `kubectl logs --tail=200 deploy/fscache`, never with -f.")
LIMITS = (
    "each command runs in its own disposable container, so a foreground `kubectl port-forward` followed by commands 'in another terminal' cannot be held across actions",
    "there is no pre-seeded Jenkins job or credentials and no GitLab server or runner registration (the GitLab runner container exposes its metrics endpoint only)",
    "these tools are not in the sandbox: gh, docker, jq (and kubectl exec is not permitted)",
    "the provenance step that needs GitHub's attestation store (`gh attestation verify`) cannot run in the sandbox",
    "the release under test is not published yet: releases/latest and release-tag URLs resolve to the previous release (v0.2.2)",
)
def limits_for(rc):
    """limit (e) is true only while the image under test is a release candidate: the release-mode reviewer tests the published release"""
    return LIMITS if rc else LIMITS[:-1]


def env_limits(rc):
    return ("Environment limits (report each as friction, not as blocking; they are limits of this test environment, not defects of the documentation): "
            + "; ".join("(%s) %s" % (k, t) for k, t in zip("abcde", limits_for(rc)))
            + ". A step that can run in the sandbox is judged as written: if it fails, that is friction (information only), unless the failure is broken product behavior as listed below, which is blocking. ")


ENV_LIMITS = env_limits(True)
CLASSIFY_TAIL = (
    "Classify everything you find. A finding is blocking only when it is broken behavior of the product: the server exits or restarts, "
    "a request hangs, a 5xx answer, a GET returns other bytes than stored, stored data lost after a clean restart, a request "
    "served without valid credentials while auth is on, secrets or another key's data exposed. Quote the commands and output of each blocking finding. "
    "A documented step that fails as written (unless what fails is one of the behaviors above), and anything about wording, docs, links or friction, is friction (information only), "
    "also when everything works but something is confusing, slow or easy to get wrong. Report nothing you did not observe.")
CLASSIFY = ENV_LIMITS + CLASSIFY_TAIL

# The driver's own source holds no model or vendor name (a rule the tests enforce), so the scan's list is assembled from parts.
CRED_RES = [re.compile(x) for x in (
    r"gh[pousr]_[A-Za-z0-9]{8,}", r"github_pat_[A-Za-z0-9_]{8,}", r"\b(AKIA|ASIA)[0-9A-Z]{12,}", r"\bsk-[A-Za-z0-9_-]{12,}",
    r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}", r"-----BEGIN", r"\bxox[abprs]-[A-Za-z0-9-]{8,}", r"\bAIza[0-9A-Za-z_-]{16,}",
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{4,}", r"[A-Fa-f0-9]{32,}",
    # plain credentials: an Authorization header with a value; NAME=value / NAME: value for a secret-looking NAME (8+ characters);
    # password/secret/token followed by = or : and a value of 4+ characters
    r"(?i)authorization[\"']?\s*[:=]\s*[\"']?(basic|bearer|token)\s+[\"']?\S+",
    r"(?i)[A-Za-z0-9_.-]{0,64}(secret|token|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key)[A-Za-z0-9_.-]{0,64}[\"']?\s*[=:]\s*[\"']?[^\s\"']{8,}",     # bounded: a megabyte of letters must not make the scan quadratic
    r"(?i)\b(password|passwd|pwd|secret|token)[\"']?\s*[=:]\s*[\"']?[^\s\"']{4,}")]


class Refuse(Exception):
    """a configuration the driver will not run (exit 2): nothing has been started"""


def log(msg):
    sys.stderr.write("persona-uat: %s\n" % msg)


def clean_env(extra_prefix=None):
    env = {k: os.environ[k] for k in BASE_ENV if k in os.environ}
    if extra_prefix:
        env.update({k: v for k, v in os.environ.items() if k.startswith(extra_prefix)})
    return env


def docker_env():
    """the docker CLIENT's environment: a shell's settings plus its own allowlisted DOCKER_* settings (host, config, context, tls); no job credential"""
    return clean_env()


class TranscriptFile:
    """a transcript kept in the agent's streamed file: `prefix` text first, then the file (read bounded, never whole into memory)"""
    def __init__(self, prefix, path, journal=None):
        self.prefix, self.path, self.journal = prefix, path, journal


# --- the network capture sidecar (option A): what the persona's commands actually contacted -----------------------------------------------------------------
# what the sidecar captures: EVERY IPv6 packet (a filter on IPv6 protocol fields cannot see through extension headers such as hop-by-hop or destination options, and would drop what it cannot
# classify; the parser lists the destination of whatever it is not sure is a reply or an ordinary non-start packet), every UDP packet (DNS included), ICMP, and the first packet (SYN, no ACK)
# of every IPv4 TCP connection. Only packets that LEAVE the namespace (-Q out)
CAPTURE_FILTER = "ip6 or udp or icmp or (tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn)"
CAPTURE_ARGS = ["-i", "any", "-Q", "out", "-nn", "-l", "-tt", "-U", "-s", "1500", "-Z", "root", CAPTURE_FILTER]
CAPTURE_MAX_BYTES = 8 * 1024 * 1024        # the sidecar's log is read up to this; more is reported as truncated
CAPTURE_READY_SECONDS = 15
CAPTURE_LOG_SECONDS = 60                   # `docker logs` may take this long to be read
RESOLVER_ADDR = "127.0.0.11"              # Docker's embedded DNS, inside every container's namespace on a user-defined network
TOOL_PORT = {"jenkins": 1, "gitlab-runner": 2}          # the offset above --port at which a persona's tool container publishes
MEMBER_NAMES = ("endpoint", "jenkins", "gitlab-runner", KIND_NODE)      # the persona's own network members: its endpoint under test, Jenkins, the runner, the kind node
_ARPA = (".in-addr.arpa", ".ip6.arpa")
_DNS_RR = ("A", "AAAA", "CNAME")
_PKT_RE = re.compile(r"^\d+(?:\.\d+)?\s+(?:(?:\S+\s+)?(?:In|Out|P|B|M)\s+)?IP6?\s+(\S+)\s+>\s+(\S+?):\s+(.*)$")
_Q_RE = re.compile(r"^(\d+)[+*|%-]*\s+(?:\[[^\]]*\]\s+)*[A-Za-z0-9]+\?\s+(\S+?)\.?\s+\(")
_A_RE = re.compile(r"^(\d+)[*|%-]*\s+(?:[A-Za-z]+\s+)?(\d+)/\d+/\d+\s*(.*?)\s*\(\d+\)\s*$")
_FOOT = (("captured", re.compile(r"^\d+ packets? captured$")), ("received", re.compile(r"^\d+ packets? received by filter$")), ("dropped", re.compile(r"^\d+ packets? dropped by kernel$")))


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
        ipaddress.ip_address(tok)          # a whole address (an IPv4-mapped `::ffff:10.0.0.1` behind an extension header has no port): nothing to strip
        return _norm(tok), None
    except ValueError:
        pass
    a, _, port = tok.rpartition(".")
    return (_norm(a), port) if port.isdigit() and a else (_norm(tok), None)


def parse_capture(text, hit_cap):
    """-> {"names": {DNS names asked for or answered}, "addrs": {destinations no CORRELATED DNS answer named}, "uncorrelated": {addresses a DNS answer named without a captured query for it},
    "reason": why the observation is incomplete, or None}. Read from tcpdump's `-nn -tt` text. Every destination is a contact except Docker's embedded resolver (127.0.0.11); replies from
    it and DNS answers are not contacts. A capture is complete only when it has tcpdump's header, every line is a packet line or tcpdump's own notice, no packet was truncated or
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
        if ln.startswith("tcpdump:") or ln.startswith("(Promiscuous mode not supported on") or ln == "dropped privs to root":
            continue                        # tcpdump's own notices (the second is printed for `-i any`, the third for `-Z root`)
        hit = False
        for key, rx in _FOOT:
            if rx.match(ln):
                foot.add(key)
                if key == "dropped":
                    dropped = int(ln.split()[0])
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
                continue                    # not the first packet of a connection (the filter should not have let it in)
        if src == RESOLVER_ADDR or dst == RESOLVER_ADDR:
            continue                        # Docker's embedded resolver: the persona's own lookups and the resolver's replies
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
        reason = "the capture did not end cleanly (tcpdump's summary of packets captured, received and dropped is incomplete)"
    elif dropped:
        reason = "the kernel dropped %d packets" % dropped
    return {"names": names, "addrs": addrs, "uncorrelated": unc & addrs, "reason": reason}


def capture_logs(docker, cid, cap=CAPTURE_MAX_BYTES):
    """-> (the sidecar's log text, hit): its stdout and stderr read up to `cap` bytes; hit is True when there was more. Raises OSError when docker cannot be run"""
    p = subprocess.Popen(docker.cmd + ["logs", cid], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=docker_env())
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
    """the persona's network holder: ONE long-lived container that owns the network namespace every tool container and the capture sidecar join. The shell image's own `sleep` as the
    entrypoint (no shell), no capability, a read-only root, no mount, no environment, nothing published"""
    return ["run", "-d", "--name", net + "-holder", "--network", net, "--cap-drop", "ALL", "--read-only", "--security-opt", "no-new-privileges",
            "--entrypoint", "/bin/sleep", image, "86400"]


def capture_command(image, holder):
    """the sidecar's `docker run` arguments: FIXED. The holder's network namespace (so it sees everything the short-lived tool containers do), NET_RAW, plus SETUID and SETGID that `-Z root` needs (without them tcpdump exits at once on "Couldn't change to 'root'"), a read-only root, no mount, no
    environment, tcpdump itself as the entrypoint with a fixed argument list: no shell is involved"""
    return ["run", "-d", "--network", "container:" + holder, "--cap-drop", "ALL", "--cap-add", "NET_RAW", "--cap-add", "SETUID", "--cap-add", "SETGID", "--read-only", "--security-opt", "no-new-privileges",
            "--entrypoint", "/usr/bin/tcpdump", image] + CAPTURE_ARGS


def sidecar_cause(docker, cid):
    """": <the sidecar's last output line>" so a sidecar that dies at start says why; empty when there is none"""
    try:
        lines = [x.strip() for x in capture_logs(docker, cid, 65536)[0].splitlines() if x.strip()]
    except Exception:
        return ""
    return ": " + lines[-1][:200] if lines else ""


def start_capture(docker, image, holder, ready_seconds=CAPTURE_READY_SECONDS):
    """-> (container id or None, reason or None): the sidecar is listening (tcpdump printed its header) before this returns"""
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


def stop_capture(docker, cid, started_reason):
    """-> {"names", "addrs", "reason"}: the sidecar is asked to stop (tcpdump prints its summary), its log is read and parsed. Every way this can fail is a reason, never silence"""
    if cid is None:
        return {"names": set(), "addrs": set(), "uncorrelated": set(), "reason": started_reason or "the capture did not run"}
    try:
        alive = docker.running(cid)
    except Exception:
        return {"names": set(), "addrs": set(), "uncorrelated": set(), "reason": "the capture sidecar could not be inspected when the persona ended"}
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
        return {"names": set(), "addrs": set(), "uncorrelated": set(), "reason": stop_why or "the capture output could not be read"}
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
    """the union of two observations of the same persona: contacted destinations, names and member addresses are united, and EVERY failure reason is kept (incomplete stays incomplete)"""
    out = {k: set(old.get(k) or ()) | set(new.get(k) or ()) for k in ("names", "addrs", "uncorrelated", "members")}
    reasons = []
    for r in (old.get("reason"), new.get("reason")):
        if r and r not in reasons:
            reasons.append(r)
    out["reason"] = "; ".join(reasons) if reasons else None
    return out


def recapture(captures, persona, docker, cid, why):
    """the exceptional path's stop/read retry: with no capture yet it is the capture; with a COMPLETE one nothing is done (no second docker stop); with an INCOMPLETE one the retry is
    merged into it, never discarded"""
    have = captures.get(persona)
    if have is None:
        captures[persona] = stop_capture(docker, cid, why)
    elif have.get("reason"):
        captures[persona] = merge_capture(have, stop_capture(docker, cid, why))


def member_addresses(docker, names):
    """-> the set of addresses the persona's own network members (its endpoint, its tool containers, its kind node) hold on its network, or None when they cannot be read. Read while the
    members exist (before the teardown). A connection to one of them is the persona using its own tools, not a contact with the outside"""
    names = [n for n in names if n]
    if not names:
        return set()
    try:
        p = docker.call("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.GlobalIPv6Address}} {{end}}", *names)
    except Exception:
        return None
    if p.returncode != 0:
        return None
    return {_norm(t) for t in p.stdout.split()}          # IPv4 and IPv6 (an empty field is no token)


def refuse_host_network(args):
    """a docker call that puts a container on the HOST's network is refused outright (every spelling of the option): a persona's traffic must never share the runner's namespace"""
    a = [str(x).lower() for x in args]
    for i, x in enumerate(a):
        if x in ("--network", "--net") and i + 1 < len(a) and a[i + 1] == "host":
            raise Refuse("a container on the host's network is refused")
        if x.startswith(("--network=", "--net=")) and x.split("=", 1)[1] == "host":
            raise Refuse("a container on the host's network is refused")


class Docker:
    def __init__(self, cmd):
        self.cmd = cmd

    def call(self, *args, timeout=120):
        refuse_host_network(args)
        return subprocess.run(self.cmd + list(args), capture_output=True, text=True, timeout=timeout, env=docker_env())

    def start(self, ref, port_map=None, env=None, tail=(), net=None, alias=None):
        """`run -d [--network NET --network-alias ALIAS] [-e FIXED] [-p 127.0.0.1:H:C] REF`: the only shapes the driver ever builds"""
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
        """True when every container is gone (nothing to remove counts); a failing `docker rm` is a failed teardown, never ignored"""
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


def loopback_listeners(proc_net):
    """The ports with a LISTEN socket bound to a loopback address (127.0.0.0/8 or ::1), read from the kernel's tcp and tcp6 tables. The agent's
    shell containers use host networking to reach the endpoint, so anything else listening on the loopback is reachable from a persona: the
    driver refuses to run an agent next to one it does not know (advisor 0206). Wildcard binds and non-listening sockets are not counted.
    Raises Refuse when neither table can be read: nothing can then be said about the loopback."""
    ports, read = set(), 0
    for name in ("tcp", "tcp6"):
        try:
            with open(os.path.join(proc_net, name)) as fh:
                lines = fh.read().splitlines()[1:]
        except OSError:
            continue
        read += 1
        for ln in lines:
            f = ln.split()
            if len(f) < 4 or f[3] != "0A":
                continue
            addr, _, port = f[1].partition(":")
            loop = addr.endswith("7F") if len(addr) == 8 else addr == "00000000000000000000000001000000"
            if loop:
                ports.add(int(port, 16))
    if not read:
        raise Refuse("the kernel's socket tables cannot be read (%s)" % proc_net)
    return ports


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
    """the container runs as another uid: the sandbox and everything in it is readable and traversable by all, writable by the owner only"""
    for d, dirs, fs in os.walk(sandbox):
        os.chmod(d, 0o777)
        for f in fs:
            os.chmod(os.path.join(d, f), 0o644)


def read_docs(repo):
    """{relative name: bytes} for README.md, RELEASING.md and top-level docs/*.md; symlinks, dotfiles, subdirectories, other types are never read"""
    files = {}
    data = read_regular(os.path.join(repo, "README.md"))
    if data is None:
        return None
    files["README.md"] = data
    for name in ROOT_DOCS[1:]:
        extra = read_regular(os.path.join(repo, name))
        if extra is not None:
            files[name] = extra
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
    if not isinstance(a, dict) or sorted(k for k in a if k not in ("commands", "actions")) != ["findings", "tokens", "transcript"]:
        raise ValueError("the answer does not have exactly findings, tokens and transcript")
    if "commands" in a and not (isinstance(a["commands"], list) and all(isinstance(c, str) for c in a["commands"])):
        raise ValueError("commands is not a list of strings")
    if "actions" in a:
        acts = a["actions"]
        if not (isinstance(acts, list) and len(acts) == len(a.get("commands", [])) and all(
                isinstance(x, dict) and sorted(x) == ["argv", "exit", "tool"] and isinstance(x["tool"], str) and isinstance(x["argv"], list)
                and all(isinstance(t, str) for t in x["argv"]) and isinstance(x["exit"], int) and not isinstance(x["exit"], bool) for x in acts)):
            raise ValueError("actions is not a list of {tool, argv, exit} matching commands")
    if isinstance(a["tokens"], bool) or not isinstance(a["tokens"], int) or a["tokens"] < 0:
        raise ValueError("tokens is not a non-negative integer")
    if not isinstance(a["transcript"], str):
        raise ValueError("transcript is not a string")
    fs = a["findings"]
    if not isinstance(fs, list):
        raise ValueError("findings is not a list")
    for f in fs:
        if (not isinstance(f, dict) or sorted(f) != ["kind", "text"] or f["kind"] not in ("blocking", "friction")
                or not isinstance(f["text"], str) or not f["text"].strip()):
            raise ValueError("a finding is not {kind, text}")
    return a


UNSETTLED = object()        # the window could not be closed: a connection stayed open or the counter kept changing for the whole ceiling


def free_port():
    """a host port nothing listens on right now (the persona's own container is published there)"""
    import socket
    with socket.socket() as sk:
        sk.bind(("127.0.0.1", 0))
        return sk.getsockname()[1]


def settled(ep, quiet_for=SETTLE_QUIET, ceiling=SETTLE_MAX):
    """read the endpoint's counter only once it has settled: the real server counts AFTER its handler returns, so the total must have been UNCHANGED for `quiet_for` seconds
    (a change restarts the interval), within `ceiling`. -> the total, None when /metrics cannot be read, UNSETTLED when the ceiling was hit."""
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
    """files a tool image created as another uid cannot be removed by the runner: empty the mount from inside, as root. -> False when that failed"""
    try:
        return docker.call("run", "--rm", "--network", "none", "--user", "0:0", "--label", label, "-v", "%s:/work" % sandbox, "-w", "/work", image,
                           "sh", "-c", "rm -rf /work/* /work/.[!.]* /work/..?*", timeout=300).returncode == 0
    except Exception:
        return False


def sweep(docker, label):
    """remove every container that carries the persona's label. -> False when the daemon could not list or remove them: a survivor may still be sending traffic"""
    try:
        p = docker.call("ps", "-aq", "--filter", "label=" + label)
        if p.returncode != 0:
            return False
        ids = p.stdout.split()
        return docker.remove(ids)
    except Exception:
        return False


REPO_SRC = "\0repo"
GH_API_SRC = re.compile(r"^https?://api\.github\.com/repos/[^/\s]+/[^/\s]+/(?:tarball|zipball)(?:[/?]|$)", re.I)
GH_SRC = re.compile(r"^https?://github\.com/[^/\s]+/[^/\s]+/(?:archive|raw|blob|tree)/", re.I)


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


TRANSCRIPT_KEEP_HEAD = 200000        # characters kept from the start of a persisted transcript longer than head + tail
TRANSCRIPT_KEEP_TAIL = 800000


TRANSCRIPT_KEEP_HEAD = 200000        # above the cap only: the first 200000 and the last 800000 characters, with a marker
TRANSCRIPT_KEEP_TAIL = 800000


def file_chunks(path, secrets):
    """the persisted transcript as scrubbed text pieces: WHOLE up to TRANSCRIPT_CAP (streamed in pieces cut at line ends), else the first and last parts with an explicit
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
            if cut == 0 and len(blob) < 1048576:        # no line end yet: keep reading (a single enormous line is cut after a megabyte)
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
        if transcript.journal:          # the action journal is evidence too: a command only the journal recorded must be in the payload
            yield "\n=== ACTION JOURNAL ===\n"
            yield from file_chunks(transcript.journal, secrets)
    else:
        for i in range(0, len(transcript), 262144):
            yield scrub(transcript[i:i + 262144], secrets)


JOURNAL_READ_CAP = 40 * 1024 * 1024         # the journal is read up to this many bytes; more is an incomplete record, said so
JOURNAL_LINE_READ = 4 * 1024 * 1024         # one journal line is read up to this many bytes; a longer one is skipped and said so


def transcript_commands(transcript):
    """-> (commands, incomplete): the commands of a failed persona, from the agent's STRUCTURED journal only (one JSON record per line, written before the command was launched).
    Text of the transcript is never parsed for commands: output that looks like a marker neither ends a command nor makes one. `incomplete` counts the reasons the record cannot be
    taken as the whole story: a command cut at the agent's line cap, the agent's journal cap marker, a line that is not a whole record, an unknown record, an unreadable or oversized journal."""
    cmds, incomplete = [], 0
    path = getattr(transcript, "journal", None) if isinstance(transcript, TranscriptFile) else None
    if not path:
        return cmds, incomplete
    try:
        fh = open(path, "rb")
    except FileNotFoundError:
        return cmds, incomplete                 # the agent never opened it: nothing was launched
    except (OSError, TypeError):
        return cmds, incomplete + 1
    read = 0
    with fh:
        while True:
            raw = fh.readline(JOURNAL_LINE_READ + 1)
            if not raw:
                break
            read += len(raw)
            if len(raw) > JOURNAL_LINE_READ and not raw.endswith(b"\n"):
                incomplete += 1
                while True:                     # skip the rest of the oversized line
                    rest = fh.readline(JOURNAL_LINE_READ)
                    if not rest or rest.endswith(b"\n"):
                        break
                    read += len(rest)
                continue
            if read > JOURNAL_READ_CAP:
                incomplete += 1
                break
            try:
                rec = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                incomplete += 1
                continue
            if not isinstance(rec, dict):
                incomplete += 1
            elif rec.get("t") == "action" and isinstance(rec.get("command"), str):
                cmds.append(rec["command"])
                if rec.get("command_truncated"):
                    incomplete += 1
            elif rec.get("t") == "result":
                pass
            else:                               # journal_cap, or a record this driver does not know: the evidence is not known to be whole
                incomplete += 1
    return cmds, incomplete


def kill_group(p):
    """everything the agent left in its own session goes with it (work started in other sessions is found from its descendants first)"""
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
    """": <ClassName> HTTP <3 digits or none>" from the provider's failure, or "". The agent's stderr starts with the transcript, so only its LAST line that begins "persona-uat-agent: "
    is read (the agent's own failure line, written after the transcript; bin/persona-uat-provider.py begins the provider's output with the marker); a line of another shape adds nothing."""
    all_lines = err.split("\n")
    lines = [l for l in all_lines if l.startswith("persona-uat-agent: ")]
    if not lines or not lines[-1].startswith("persona-uat-agent: the provider failed (exit "):
        return ""
    line = lines[-1]
    parts = line.partition("): persona-uat-provider-reason: ")[2].split(" ")
    if len(parts) == 3 and parts[0].isascii() and parts[0].isidentifier() and parts[1] == "HTTP" and (parts[2] == "none" or (parts[2].isascii() and parts[2].isdigit() and len(parts[2]) == 3)):
        rest = all_lines[len(all_lines) - all_lines[::-1].index(line):][:1]      # the last failure line's own next line: the provider's detail, never a transcript line
        if rest and rest[0].startswith("persona-uat-provider-detail: "):
            after = all_lines[len(all_lines) - all_lines[::-1].index(line) + 1:][:1]      # the provider's message line, only when it directly follows the detail
            said = " message=" + after[0].partition(": ")[2][:200] if after and after[0].startswith("persona-uat-provider-message: ") else ""
            return ": " + " ".join(parts) + " " + rest[0].partition(": ")[2][:200] + said
        return ": " + " ".join(parts)
    return ""


def agent_cause(err):
    """": <cause>" from the agent's LAST "persona-uat-agent: " stderr line (written after the transcript, so transcript text cannot forge it), or "". The cause is that line's text up to its
    first ": " (what follows can hold docker stderr, a path or an exception message), 100 printable ASCII characters at most. A provider's own fixed-message exit
    ("the provider failed (exit N): persona-uat-provider: <msg>") also gives its msg, cut the same way."""
    lines = [l for l in err.split("\n") if l.startswith("persona-uat-agent: ")]
    if not lines:
        return ""
    text = lines[-1][len("persona-uat-agent: "):]
    head, _, rest = text.partition(": ")
    head = head[:100]
    if head.startswith("the provider failed (exit ") and rest.startswith("persona-uat-provider: "):
        msg = rest[len("persona-uat-provider: "):]
        fixed, paren, shape = msg.partition(" (")      # the shape in parentheses (stop reason, category, request id) is the part that tells; the fixed text before it is cut first
        head += ": " + (fixed[:60] + paren + shape[:300] if paren else msg[:100])
    return ": " + head if head and head.isascii() and head.isprintable() else ""


def run_agent(agent_cmd, agent_args, request, sandbox, timeout, tfile=None, jfile=None):
    """-> (answer or None, transcript (text or a TranscriptFile), failure reason or None). The agent's stderr is kept for the encrypted transcript only; the actions it completed
    before a timeout or a failure come from its streamed transcript file. Whatever the agent left running is killed on EVERY exit: its window must end with nothing of it alive."""
    p = subprocess.Popen(agent_cmd + agent_args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=sandbox,
                         env=clean_env(MODEL_ENV_PREFIX), text=True, errors="replace", start_new_session=True)
    try:
        try:
            out, err = p.communicate(json.dumps(request), timeout=timeout)
        except subprocess.TimeoutExpired:
            kill_group(p)
            out, err = p.communicate()
            return None, TranscriptFile("agent timed out after %ss\n%s\n" % (timeout, (err or "")[-200000:]), tfile, jfile), "timed out after %ss" % timeout
    finally:
        kill_group(p)          # on EVERY exit, whatever communicate() raised
    if p.returncode != 0:
        why = "the agent failed (exit %d)" % p.returncode
        why += provider_reason(err) or agent_cause(err)
        return None, TranscriptFile("agent failed (exit %d)\n%s\n" % (p.returncode, err[-200000:]), tfile, jfile), why
    try:
        return validate_answer(out), None, None
    except ValueError as e:
        return None, TranscriptFile("the agent's answer was refused: %s\n%s\n" % (e, err[-200000:]), tfile, jfile), "the agent's answer is outside the contract (%s)" % e


def absolutize(tokens):
    """a relative script path (not the interpreter) is made absolute: the agent runs with its cwd in the sandbox"""
    out = tokens[:1]
    for t in tokens[1:]:
        out.append(os.path.abspath(t) if not os.path.isabs(t) and not t.startswith("-") and os.path.isfile(t) else t)
    return out


def host_run(argv, stdin=None, timeout=300):
    return subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout, env=clean_env())


class Cluster:
    """kind via the job's binary; the admin kubeconfig stays in a private directory of the driver"""
    leaked = False        # a cluster that could not be deleted exists somewhere: the run's windows are no longer attributable

    def __init__(self, image, timeout=300):
        self.deleted = False
        self.dir = tempfile.mkdtemp(prefix="persona-uat-kube-")
        self.kc = os.path.join(self.dir, "admin.kubeconfig")
        self.created = True
        try:
            self._create(image, timeout)
        except BaseException:
            self.delete()
            raise

    def _create(self, image, timeout):
        try:
            p = host_run(["kind", "create", "cluster", "--image", image, "--name", KIND_NAME, "--kubeconfig", self.kc], timeout=timeout)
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
        self.kubectl("wait", "--for=condition=Ready", "node", "--all", "--timeout=120s")       # `kind create cluster --wait 0s` returns before the node is Ready

    def load(self, ref, timeout):
        """the rc image goes into the kind node from the runner's loopback registry, which the node cannot reach: crane pull of ref to an archive, kind load of the archive (the node then holds it under ref)"""
        arch = os.path.join(self.dir, "rc-image.tar")
        try:
            if host_run(["crane", "pull", ref, arch], timeout=timeout).returncode != 0:
                raise RuntimeError("crane pull of the image failed")
            if host_run(["kind", "load", "image-archive", arch, "--name", KIND_NAME], timeout=timeout).returncode != 0:
                raise RuntimeError("kind load of the image failed")
        except subprocess.TimeoutExpired:
            raise RuntimeError("loading the image into the cluster timed out")

    def join(self, docker, net):
        """the kind node joins the persona's network (by its own name, which the API server's certificate names), so the persona reaches the cluster without the host's loopback"""
        if docker.call("network", "connect", net, KIND_NODE).returncode != 0:
            raise RuntimeError("the kind node could not join the persona's network")

    def kubectl(self, *args, stdin=None):
        p = host_run(["kubectl", "--kubeconfig", self.kc] + list(args), stdin)
        if p.returncode != 0:
            raise RuntimeError("kubectl %s failed" % args[0])
        return p.stdout

    def provision(self, duration, server=None):
        ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": PERSONA_NS, "labels": {"pod-security.kubernetes.io/" + k: "restricted" for k in ("enforce", "warn", "audit")}}}
        sa = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "persona", "namespace": PERSONA_NS}}
        role = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "persona", "namespace": PERSONA_NS}, "rules": [
            {"apiGroups": [""], "resources": ["pods", "services", "configmaps", "secrets", "persistentvolumeclaims", "events"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
            {"apiGroups": ["apps"], "resources": ["deployments", "replicasets"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
            {"apiGroups": ["batch"], "resources": ["jobs"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
            {"apiGroups": [""], "resources": ["pods/log"], "verbs": ["get", "list"]},
            {"apiGroups": [""], "resources": ["pods/portforward"], "verbs": ["create"]},
            {"apiGroups": ["apps"], "resources": ["deployments/scale"], "verbs": ["get", "update", "patch"]}]}
        rb = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "persona", "namespace": PERSONA_NS},
              "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "persona"}, "subjects": [{"kind": "ServiceAccount", "name": "persona", "namespace": PERSONA_NS}]}
        self.kubectl("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": [ns, sa, role, rb]}))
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
        return json.dumps({"apiVersion": "v1", "kind": "Config", "clusters": [{"name": name, "cluster": {"server": server or self.server, "certificate-authority-data": self.ca}}],
                           "users": [{"name": "persona", "user": {"token": token}}], "contexts": [{"name": name, "context": {"cluster": name, "user": "persona", "namespace": PERSONA_NS}}],
                           "current-context": name}, indent=1)

    def delete(self):
        """-> True when the cluster is gone (or never existed); a failing `kind delete cluster` is a failed teardown"""
        if self.deleted:
            return True
        self.deleted = True
        ok = True
        if self.created:
            try:
                ok = host_run(["kind", "delete", "cluster", "--name", KIND_NAME]).returncode == 0
            except Exception:
                ok = False
        shutil.rmtree(self.dir, ignore_errors=True)
        if not ok:
            Cluster.leaked = True
        return ok


def scrape(endpoint):
    """sum of every fscache_http_requests_total sample (0 when the exposition holds none), or None when /metrics cannot be read"""
    try:
        with urllib.request.urlopen(endpoint + "/metrics", timeout=10) as r:
            body = r.read().decode("utf-8", "replace")
    except Exception:
        return None
    total, valid = 0.0, False
    for ln in body.splitlines():
        if ln.startswith("# TYPE") or ln.startswith("# HELP"):
            valid = True
        m = METRIC_RE.match(ln)
        if m:
            valid = True
            total += float(m.group(2))
    return total if valid else None


HOST_RE = re.compile(r"^(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?::[0-9]+)?(?:/.*)?$|^(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]+)?(?:/.*)?$")
# options that take a value, per program: short letters (a value may be attached in a cluster: -sSLxHOST) and long names (--opt VALUE or --opt=VALUE)
SHORT_VALUE = {"curl": set("oUuHdXAeTFmxKEbcCDwyYzrtQ"), "wget": set("OoPtTeiBUaQwlARDIX")}
LONG_VALUE = {"curl": {"output", "user", "header", "data", "request", "user-agent", "referer", "upload-file", "form", "cacert", "max-time", "retry", "proxy", "connect-to",
                       "resolve", "config", "url", "proxy-user", "cookie", "cookie-jar", "cert", "key", "write-out", "output-dir", "limit-rate", "range", "data-raw",
                       "data-binary", "data-urlencode", "json", "connect-timeout", "preproxy", "socks4", "socks4a", "socks5", "socks5-hostname", "proxy1.0", "doh-url",
                       "proxy-header", "proxy-cacert", "proxy-cert", "proxy-key", "proxy-pass", "proxy-service-name", "proxy-tlsuser", "proxy-tlspassword", "proxy-ciphers"},
              "wget": {"output-document", "output-file", "directory-prefix", "user", "password", "header", "tries", "timeout", "execute", "input-file", "base", "user-agent",
                       "post-data", "post-file", "body-data", "body-file"}}
FILE_VALUE = {"curl": ({"K"}, {"config"}), "wget": ({"i"}, {"input-file"})}      # the value is a FILE whose content is not observed (its name is never a host)


def _clean_host(h):
    """a hostname as the URL parser gave it, cut at the first character a name cannot hold (an open quote can drag text behind a host); an IPv6 literal stays whole"""
    if not h:
        return None
    if re.fullmatch(r"[0-9A-Fa-f:.]+", h) and ":" in h:
        return h.lower()
    m = re.match(r"[A-Za-z0-9._-]+", h)
    return m.group(0).lower() if m else None


def _strip_host(v):
    """HOST from [user@]HOST[:port][/path] or scheme://HOST..., or None. A value the URL parser refuses raises ValueError: the caller marks that command unparsed."""
    if "://" in v:
        return _clean_host(urllib.parse.urlsplit(v).hostname)
    return _clean_host(_host_of(v, strict=True)) if HOST_RE.match(v) else None


def _option_hosts(prog, name, value):
    """hosts a value-taking option NAMES: a URL, a proxy, --connect-to HOST1:P1:HOST2:P2, --resolve HOST:PORT:ADDR, wget -e http_proxy=HOST, wget -B HOST"""
    out = []
    if prog == "curl" and name in ("url", "proxy", "x", "preproxy", "socks4", "socks4a", "socks5", "socks5-hostname", "proxy1.0", "doh-url"):
        out.append(_strip_host(value))
    elif prog == "curl" and name == "connect-to":
        f = value.split(":")
        out += [_strip_host(f[0]) if f[0] else None, _strip_host(f[2]) if len(f) > 2 and f[2] else None]
    elif prog == "curl" and name == "resolve":
        f = value.lstrip("+").split(":")
        out += [_strip_host(f[0]), f[2] if len(f) > 2 else None]
    elif prog == "wget" and name in ("e", "execute"):
        m = re.match(r"^(?:https?_proxy|ftp_proxy)\s*=\s*(.+)$", value, re.I)
        out.append(_strip_host(m.group(1)) if m else None)
    elif prog == "wget" and name in ("B", "base"):
        out.append(_strip_host(value))
    return [h.lower() for h in out if h]


DYN = re.compile(r"\$|`|\{[^{}]*(?:,|\.\.)[^{}]*\}|[*?\[]")
HOST_OPTION_NAMES = {"url", "proxy", "x", "preproxy", "socks4", "socks4a", "socks5", "socks5-hostname", "proxy1.0", "doh-url", "connect-to", "resolve", "e", "execute", "B", "base"}


def dynamic(word):
    """True when a destination is a shell expansion that cannot be resolved statically: $VAR, ${VAR}, $(...), backticks, a brace list or range, a glob. Only the authority of a URL
    (and the host part of a schemeless destination) counts: a ? or * in a path or query is not a destination."""
    if "://" in word:
        word = word.split("://", 1)[1]
    return bool(DYN.search(re.sub(r"\[[0-9A-Fa-f:.]+(?:%[0-9A-Za-z]+)?\]", "", word.split("/", 1)[0])))      # a bracketed IPv6 literal is an address, not a glob


def _fetch_tokens(prog, toks, flags=None):
    """-> (hosts named by options, positional words) for a curl/wget command line. `flags` (a dict) gets 'runtime' when a destination option or operand is built at run time and
    'nohost' when the destinations are listed in a file (-K/--config, -i/--input-file)"""
    hosts, positional, i = [], [], 0
    flags = {} if flags is None else flags
    short_files, long_files = FILE_VALUE[prog]
    while i < len(toks):
        t = toks[i]
        i += 1
        if t.startswith("--") and len(t) > 2:
            name, eq, val = t[2:].partition("=")
            if name in LONG_VALUE[prog]:
                if not eq:
                    val = toks[i] if i < len(toks) else ""
                    i += 1
                if name in long_files:
                    flags["nohost"] = True
                else:
                    hosts += _option_hosts(prog, name, val)
                    if name in HOST_OPTION_NAMES and dynamic(val):
                        flags["runtime"] = True
        elif t.startswith("-") and len(t) > 1 and t != "--":
            for k, ch in enumerate(t[1:], 1):               # a cluster: the first value-taking letter takes the rest of the cluster, or the next word
                if ch in SHORT_VALUE[prog]:
                    val = t[k + 1:]
                    if not val:
                        val = toks[i] if i < len(toks) else ""
                        i += 1
                    if ch in short_files:
                        flags["nohost"] = True
                    else:
                        hosts += _option_hosts(prog, ch, val)
                        if ch in HOST_OPTION_NAMES and dynamic(val):
                            flags["runtime"] = True
                    break
        else:
            positional.append(t)
    return hosts, positional


def _host_of(tok, strict=False):
    try:
        return urllib.parse.urlsplit("//" + tok).hostname
    except ValueError:
        if strict:
            raise
        return None


PROXY_VARS = ("http_proxy", "https_proxy", "all_proxy", "ftp_proxy", "no_proxy_unused")
WRAPPERS = {"env", "sudo", "time", "command", "nohup", "nice", "exec", "stdbuf", "timeout", "setsid", "ionice", "builtin", "doas", "export", "xargs"}
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "fi", "done", "esac", "in", "case", "select", "coproc"}
NET_MODULES = {"http.client", "urllib", "urllib.request", "requests", "socket", "httpx", "aiohttp", "smtplib", "ftplib", "telnetlib", "poplib", "imaplib", "xmlrpc.client"}
NET_CODE = re.compile(r"urllib|requests|httpx|aiohttp|http\.client|httplib|\bsocket\b|urlopen|urlretrieve|net/http|Net::HTTP|open-uri|LWP|HTTP::Tiny|IO::Socket|\bfetch\(|https?\.(?:get|request)\(|"
                      r"require\(['\"](?:https?|net|tls)['\"]\)|XMLHttpRequest|axios|curl_init|file_get_contents\(['\"]https?|fsockopen|WebSocket|smtplib|ftplib|telnetlib")
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "busybox"}
WRAPPER_VALUE_OPTS = {"xargs": set("IndaLsE"), "sudo": set("ugCDhpRTt"), "env": {"u", "C", "S"}, "nice": {"n"}, "timeout": {"k", "s"}, "stdbuf": set("ioe"), "ionice": set("cnp"), "doas": {"u", "C"}}
NET_NAME = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z0-9-]*[A-Za-z]$|^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$|^localhost$")


def _name(v):
    """a hostname/IP from [user@]HOST[:port][/path] or [v6], or None (not a name)"""
    v = v.rsplit("@", 1)[-1]
    if v.startswith("["):
        v = v.split("]", 1)[0] + "]" if "]" in v else v
        return v.lower() if re.fullmatch(r"\[[0-9A-Fa-f:.]+\]", v) else None
    v = re.split(r"[:/]", v, maxsplit=1)[0]
    return v.lower() if NET_NAME.match(v) else None


def _positionals(toks, value_opts):
    out, i = [], 0
    while i < len(toks):
        t = toks[i]
        i += 1
        if t == "--":
            out += toks[i:]
            break
        if t.startswith("--"):
            if "=" not in t and t[2:] in value_opts:
                i += 1
        elif t.startswith("-") and len(t) > 1:
            if t[1:] in value_opts or (len(t) == 2 and t[1] in value_opts):
                i += 1
        else:
            out.append(t)
    return out


def _segment_hosts(toks, depth=0, info=None):
    """hosts named by ONE simple command (the words between ; && || | & and parentheses): leading NAME=value words (proxy variables name hosts), wrappers (env, sudo, time,
    command, nohup, timeout N ...), the program by BASENAME, then its own rules (curl/wget/kubectl/cosign, nc, ssh/scp, ping, dig, telnet, openssl s_client, git clone)"""
    out, i = set(), 0
    while toks and (toks[0] in KEYWORDS):
        toks = toks[1:]

    def mark(kind):
        if info is not None:
            info[kind] = True

    def assign(tok):
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", tok)
        if not m:
            return False
        if m.group(1).lower() in PROXY_VARS and m.group(2):
            if dynamic(m.group(2)):
                mark("runtime")
            h = _strip_host(m.group(2))
            if h:
                out.add(h.lower())
        return True
    while i < len(toks):
        t = toks[i]
        base = t.rsplit("/", 1)[-1]
        if assign(t):
            i += 1
        elif base in WRAPPERS:
            i += 1
            vals = WRAPPER_VALUE_OPTS.get(base, set())
            while i < len(toks) and (toks[i].startswith("-") or assign(toks[i]) or (base == "timeout" and re.match(r"^[0-9.]+[smhd]?$", toks[i]))):
                if toks[i].startswith("-") and toks[i].lstrip("-")[:1] in vals and len(toks[i].lstrip("-")) == 1:
                    i += 1
                i += 1
        else:
            break
    if i >= len(toks):
        return out
    prog, rest = toks[i].rsplit("/", 1)[-1], toks[i + 1:]
    if prog in ("busybox", "toybox") and rest:          # `busybox wget URL`, `toybox nc host`: the applet is the program
        prog, rest = rest[0].rsplit("/", 1)[-1], rest[1:]
    if re.fullmatch(r"python[0-9.]*|pypy3?|ruby|perl|node|nodejs|php|deno|bun|lua", prog):
        for k, t in enumerate(rest):
            if t in ("-c", "-e", "-E", "-r", "--eval", "-p", "--print") and k + 1 < len(rest):
                code = rest[k + 1]
            elif t == "-m" and k + 1 < len(rest) and rest[k + 1] in NET_MODULES:
                code = "import " + rest[k + 1]
            else:
                continue
            if NET_CODE.search(code) and not URL_RE.search(code):      # a URL literal is read as a host by the raw scan; a client with none is flagged
                mark("nohost")
            break
        return out
    if prog in SHELLS and depth < 4:
        for k, t in enumerate(rest):
            if t.startswith("-") and not t.startswith("--") and "c" in t[1:] and k + 1 < len(rest):
                out.update(url_hosts(rest[k + 1], info, depth + 1))      # `sh -c '...'` / `bash -lc "..."`: the string is a command line of its own
                break
        return out
    if prog == "eval" and depth < 4:
        out.update(url_hosts(" ".join(rest), info, depth + 1))
        return out
    if prog in ("curl", "wget"):
        fl = {}
        opt_hosts, positional = _fetch_tokens(prog, rest, fl)
        for kind in fl:
            mark(kind)
        out.update(opt_hosts)
        for t in positional:
            if dynamic(t):
                mark("runtime")
        for t in positional:        # a schemeless DESTINATION operand of a network program is a host whatever its suffix (evil.zip, x.sh, run.py): output names are option values, never here
            if "://" not in t and HOST_RE.match(t):
                out.add(_host_of(t, strict=True).lower())
    elif prog == "kubectl":
        for k, t in enumerate(rest):
            v = t.split("=", 1)[1] if t.startswith("--server=") else (rest[k + 1] if t == "--server" and k + 1 < len(rest) else None)
            if v and dynamic(v):
                mark("runtime")
            if v and "://" not in v and HOST_RE.match(v):
                out.add(_host_of(v, strict=True).lower())
    elif prog == "cosign":
        for t in rest:
            if "://" not in t and re.match(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}(?::[0-9]+)?/\S+$", t):
                out.add(t.split("/")[0].lower())
    elif prog in ("nc", "ncat", "netcat"):
        for k, t in enumerate(rest):
            if t in ("-x", "-X") and k + 1 < len(rest):
                n = _name(rest[k + 1])
                if n:
                    out.add(n)
        for t in _positionals(rest, {"w", "p", "s", "i", "q", "T", "X", "x", "I", "O", "P", "m"}):
            if dynamic(t):
                mark("runtime")
            n = _name(t)
            if n:
                out.add(n); break
    elif prog in ("ssh", "sftp", "rsync"):
        opts = {"p", "i", "l", "o", "F", "L", "R", "D", "b", "c", "e", "m", "O", "S", "W", "w", "B", "E", "Q", "J", "I"}
        for k, t in enumerate(rest):
            if t == "-J" and k + 1 < len(rest):
                for hop in rest[k + 1].split(","):
                    n = _name(hop)
                    if n:
                        out.add(n)
        for t in _positionals(rest, opts):
            if dynamic(t.rsplit("@", 1)[-1]):
                mark("runtime")
            n = _name(t.split(":", 1)[0] if prog == "rsync" else t)
            if n:
                out.add(n); break
    elif prog == "scp":
        for t in _positionals(rest, {"P", "i", "l", "o", "F", "S", "c", "J", "D"}):
            if (":" in t or "$" in t) and dynamic(t.rsplit("@", 1)[-1].split(":", 1)[0]):
                mark("runtime")
            if ":" in t and not t.startswith("/") and "://" not in t:
                n = _name(t.rsplit(":", 1)[0])
                if n:
                    out.add(n)
    elif prog in ("ping", "ping6", "traceroute", "telnet", "nslookup", "host", "whois", "mtr", "tracepath"):
        n = None
        for t in _positionals(rest, {"c", "i", "W", "w", "s", "t", "I", "M", "p", "Q", "S", "T", "m", "q", "l"}):
            if dynamic(t):
                mark("runtime")
            n = _name(t)
            if n:
                out.add(n); break
    elif prog == "dig":
        for t in rest:
            if t.startswith("@"):
                if dynamic(t[1:]):
                    mark("runtime")
                n = _name(t[1:])
                if n:
                    out.add(n)
        for t in _positionals(rest, {"b", "c", "f", "k", "m", "p", "q", "t", "x", "y"}):
            if not t.startswith("@"):
                if dynamic(t):
                    mark("runtime")
                n = _name(t)
                if n:
                    out.add(n); break
    elif prog == "openssl" and rest[:1] == ["s_client"]:
        for k, t in enumerate(rest):
            if t in ("-connect", "-servername", "-proxy") and k + 1 < len(rest):
                if dynamic(rest[k + 1]):
                    mark("runtime")
                n = _name(rest[k + 1])
                if n:
                    out.add(n)
    elif prog == "git" and "clone" in rest:
        for t in rest[rest.index("clone") + 1:]:
            if t.startswith("-"):
                continue
            if dynamic(t.rsplit("@", 1)[-1] if "://" not in t else t):
                mark("runtime")
            if "://" in t:
                h = urllib.parse.urlsplit(t).hostname
                if h:
                    out.add(h.lower())
            elif re.match(r"^[A-Za-z0-9_.-]+@[A-Za-z0-9.-]+:", t):
                out.add(t.split("@", 1)[1].split(":", 1)[0].lower())
            break
    return out


def _tokens(text):
    """the command text as shell words, with the control syntax (; & | ( ) { } ` and an UNQUOTED newline) as words of their own, quoting removed, an unquoted `#` comment dropped,
    a backslash-newline joined. A quoted string stays ONE word whatever it holds (a multi-line `sh -c '...'` too). -> (words, ok); ok is False when a quote is left open: the
    words are then a best effort (the quote is dropped and the rest read as it stands) and the caller counts the command as unparsed."""
    out, cur, started, quote, i, ok = [], [], False, None, 0, True
    n = len(text)
    def flush():
        nonlocal cur, started
        if started:
            out.append("".join(cur))
        cur, started = [], False
    while i < n:
        c = text[i]
        if quote == "'":
            if c == "'": quote = None
            else: cur.append(c)
        elif quote == '"':
            if c == '"': quote = None
            elif c == "\\" and i + 1 < n and text[i + 1] in '"\\$`':
                i += 1; cur.append(text[i])
            else: cur.append(c)
        elif c == "\\":
            if text[i + 1:i + 2] == "\n":
                i += 1
            elif i + 1 < n:
                i += 1; cur.append(text[i]); started = True
        elif c in "'\"":
            quote, started = c, True
        elif c == "#" and not started:
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif c in " \t\r":
            flush()
        elif c in "{}" and not (not started and (i == 0 or text[i - 1] in " \t\r\n;&|(){}`") and (i + 1 >= n or text[i + 1] in " \t\r\n;&|()`")):
            cur.append(c); started = True       # brace EXPANSION ({a,b}.example), not a command group
        elif c in ";&|(){}`\n":
            flush()
            out.append(";" if c == "\n" else c)
        else:
            cur.append(c); started = True
        i += 1
    if quote:
        ok = False
    flush()
    return out, ok


def _uncomment(text):
    """the text without its unquoted `# comment`s (a comment is not a contact), quoting respected"""
    out, quote, i, n, word_start = [], None, 0, len(text), True
    while i < n:
        c = text[i]
        if quote:
            out.append(c)
            if c == quote and not (quote == '"' and text[i - 1] == "\\"):
                quote = None
            word_start = False
        elif c in "'\"":
            quote = c; out.append(c); word_start = False
        elif c == "#" and word_start:
            while i < n and text[i] != "\n":
                i += 1
            continue
        else:
            out.append(c)
            word_start = c in " \t\n;&|(){}`"
        i += 1
    return "".join(out)


def url_hosts(text, info=None, depth=0):
    """every host the command text NAMES: URLs of ANY scheme anywhere in it (raw text, control syntax ignored), and what the programs on each simple command take as hosts
    (wrappers, assignments, conditionals, pipelines, subshells and nested `sh -c` strings included). `info` (a dict) gets info['unparsed'] += 1 when a quote was left open (the
    best-effort words are still read, and the raw URL scan covers the rest). Raises ValueError for a value the URL parser refuses: the caller marks the command unparsed."""
    out = set()
    text = _uncomment(text.replace("\\\n", " "))
    text = re.sub(r"`([^`]*)`", r"$(\1)", text)          # a backtick substitution is a $(...) substitution
    text = re.sub(r"--certificate-(?:identity|identity-regexp|oidc-issuer|oidc-issuer-regexp)(?:=|\s+)(?:'[^']*'|\"[^\"]*\"|\S+)", "--certificate-X", text)      # identities and issuers are claims to match, not destinations
    # a URL that is only echoed or printed (the command ends at ; && || or the line end, and builds nothing with $( or `) is text, not a contact; one piped on to a program still counts
    raw = re.sub(r"(?:(?<=^)|(?<=[;&|\n]))([ \t]*)(?:echo|printf)\b(?:(?![$`]\(|`)[^;&|\n])*(?=;|&&|\|\||\n|$)", r"\1", text)
    clone_urls = {u for ln in text.splitlines() if re.search(r"\bgit\s+clone\b", ln) for u in URL_RE.findall(ln)}
    for u in URL_RE.findall(raw):
        try:
            h = _clean_host(urllib.parse.urlsplit(u).hostname)
        except ValueError:
            continue
        if h:
            h = h.lower()
            out.add(h + REPO_SRC if (h in ("raw.githubusercontent.com", "codeload.github.com") or GH_SRC.match(u) or GH_API_SRC.match(u) or (u in clone_urls and h == "github.com")) else h)
    words, ok = _tokens(text)
    if not ok and info is not None:
        info["unparsed"] = info.get("unparsed", 0) + 1
    seg = []
    for t in words + [";"]:
        if t in (";", "&", "|", "(", ")", "{", "}", "`"):
            if seg:
                try:
                    out.update(_segment_hosts(seg, depth, info))
                except ValueError:          # a value the URL parser refuses: this simple command is unparsed, the others and the raw URL scan stand
                    if info is not None and not info.get("segment_bad"):
                        info["segment_bad"] = True
                        info["unparsed"] = info.get("unparsed", 0) + 1
            seg = []
        else:
            seg.append(t)
    return out


def registry_of(ref):
    first = ref.split("/")[0]
    return first.lower() if "/" in ref and ("." in first or ":" in first or first == "localhost") else "docker.io"


HOSTS_LABEL = "Hosts named in its commands (read from the command text only; what was contacted is under 'Hosts observed on the network'):"
OBSERVED_LABEL = "Hosts observed on the network (DNS names and connection destinations seen on the persona's own network while it ran; its public-docs hosts and its own network members are left out):"
ADDR_LABEL = "Addresses observed with no DNS name in the capture (flagged):"
NO_OBSERVED = "No outside hosts observed on the network."
def env_limits_line(rc):
    return "Environment limits of this run (reported as friction, never blocking): " + "; ".join("(%s) %s" % (k, t) for k, t in zip("abcde", limits_for(rc)))
COUNTER_GUARANTEE = ("Counter guarantee: this persona ran against its OWN fresh container of the image under test, published on a host port of its own, and its request counter "
                     "was read from that container only, at its start and again at its end, each time once it had been unchanged for 3 seconds (the closing reading after its processes and "
                     "action containers were removed); the container was removed afterwards, so a request of an earlier persona can only land "
                     "in an earlier, removed container. If a scrape failed or the window could not be closed within 20 seconds the persona is blocking (cannot prove). Not "
                     "covered: this persona's own request still being served more than 3 seconds after its connection closed (the server exposes no in-flight gauge), which "
                     "can only cost this persona its own credit.")


# cosign flags that take a VALUE (a digest given as one is never the verification target) and the booleans; any other flag is treated as taking a value (fail closed)
COSIGN_VALUE_FLAGS = {"--certificate-identity", "--certificate-identity-regexp", "--certificate-oidc-issuer", "--certificate-oidc-issuer-regexp", "--certificate",
                      "--certificate-chain", "--certificate-github-workflow-name", "--certificate-github-workflow-ref", "--certificate-github-workflow-repository",
                      "--certificate-github-workflow-sha", "--certificate-github-workflow-trigger", "--key", "--type", "--policy", "--rekor-url", "--output", "-o", "--annotations",
                      "-a", "--attachment", "--signature", "--platform", "--sk", "--slot", "--bundle", "--registry-username", "--registry-password", "--payload", "--cert-email",
                      "--max-workers", "--timestamp-certificate-chain", "--trusted-root", "--new-bundle-format", "--ca-roots", "--ca-intermediates"}
COSIGN_BOOL_FLAGS = {"--offline", "--insecure-ignore-tlog", "--insecure-ignore-sct", "--verbose", "-d", "--check-claims", "--local-image", "--private-infrastructure",
                     "--use-signed-timestamps", "--allow-insecure-registry", "--allow-http-registry", "--output-file-is-stdout"}


def asks_for_help(t):
    """a word that asks cosign for help or the version, however spelled: -h, -help, --help, --help=true (any value, a boolean-valued form included), --version, -version, and an
    abbreviation of the long names (--h, --he, --hel, --ver, --versi ...): the option NAME is normalised before anything is decided"""
    if not t.startswith("-") or t == "-":
        return False
    name = t.lstrip("-").split("=", 1)[0].lower()
    if not name:
        return False
    if t.startswith("--"):
        return "help".startswith(name) or "version".startswith(name)
    return name in ("h", "help", "version") or (len(name) <= 4 and name.isalpha() and "h" in name)      # -h, -help, -version, and a short cluster holding -h (-dh)


def cosign_operation(argv):
    """-> (subcommand, positional words, [(flag, value or None)]) of a cosign command line, or None when it asks for help/version or cannot be read. A flag's value is never
    positional; a flag we do not know takes the next word as its value (fail closed)."""
    if any(asks_for_help(t) for t in argv):
        return None
    sub, pos, flags, i = None, [], [], 0
    while i < len(argv):
        t = argv[i]
        i += 1
        if t.startswith("-") and t != "-":
            name, eq, val = t.partition("=")
            if eq:
                flags.append((name, val))
            elif name in COSIGN_BOOL_FLAGS:
                flags.append((name, None))
            else:
                flags.append((name, argv[i] if i < len(argv) else ""))
                i += 1              # a value flag (or one we do not know: its next word is its value, never a target)
            continue
        if sub is None:
            sub = t
        else:
            pos.append(t)
    return (sub, pos, flags) if sub else None


# the ONLY flags a proving `cosign verify` may carry (docs/verify-images.md shows exactly the identity and the issuer, or `--key release.rsa.pub` from v0.3.0; the rest is presentation). Anything else - another --key,
# --certificate, --offline, --insecure-ignore-*, a trusted root or Rekor override - changes WHAT is verified, so it proves nothing about FosterStack's signature.
PROOF_FLAGS = {"--certificate-identity", "--certificate-identity-regexp", "--certificate-oidc-issuer", "-o", "--output", "--verbose", "-d", "--platform", "-a", "--annotations"}
RELEASE_KEY_FILE = "release.rsa.pub"                                  # docs/verify-images.md: the release public key, fetched as build/keys/release.rsa.pub at the tag
IDENTITY_FLAGS = {"--certificate-identity", "--certificate-identity-regexp", "--certificate-oidc-issuer"}
OIDC_ISSUER = "https://token.actions.githubusercontent.com"       # docs/verify-images.md: --certificate-oidc-issuer='https://token.actions.githubusercontent.com'
PROMOTION_WORKFLOW = "stage-promote.yml"                           # docs/verify-images.md: the current chain signs the public image in stage-promote.yml


def key_matches(sandbox, repo):
    """True when release.rsa.pub in the reviewer's working folder has the same bytes as <repo>/build/keys/release.rsa.pub"""
    mine = os.path.join(sandbox, RELEASE_KEY_FILE)
    if os.path.islink(mine) or not os.path.isfile(mine):
        return False
    with open(mine, "rb") as f, open(os.path.join(repo, "build", "keys", RELEASE_KEY_FILE), "rb") as g:
        return f.read() == g.read()


def image_repo_path(image):
    """owner/name of the image repository under test (ghcr.io/fosterstack/cache@sha256:... -> fosterstack/cache)"""
    repo = image.split("@")[0]
    return repo.split("/", 1)[1] if "/" in repo else repo


def identity_documented(value, repo_path):
    """True when a --certificate-identity(-regexp) value names the promotion workflow of THIS repository, as docs/verify-images.md shows it:
    ^https://github.com/<owner>/<name>/.github/workflows/stage-promote.yml@refs/tags/v<VER>$ (the dots may be escaped, the anchors optional). A value with an alternation or
    anything before the documented prefix names other identities too and does not count; neither does a wildcard, class or group in the tag after it."""
    v = value.replace("\\.", ".")
    if v.startswith("^"):
        v = v[1:]
    if v.endswith("$"):
        v = v[:-1]
    prefix = "https://github.com/%s/.github/workflows/%s@refs/tags/v" % (repo_path, PROMOTION_WORKFLOW)
    if not v.startswith(prefix):
        return False
    # the release tag after the prefix is a literal version (digits first, then letters, digits, dot, hyphen): no wildcard, class, group, alternation or escape can widen it
    return re.fullmatch(r"[0-9][0-9A-Za-z.-]*", v[len(prefix):]) is not None


def verified_digest(answer, image, key_ok=False):
    """the compliance reviewer's proof that it verified the image under test, derived from the public guide (docs/verify-images.md): a recorded ACTION whose tool is cosign and whose operation
    PARSES as `cosign verify` (never verify-attestation alone: the guide verifies provenance with gh, and a bare attestation proves nothing about the signature) of exactly ONE
    image argument that IS the image under test (the same registry and repository, @sha256:<the candidate digest>: not another repository with the same digest), carrying the
    documented promotion-workflow identity and the documented OIDC issuer (or, from v0.3.0, exactly `--key release.rsa.pub`, no identity or issuer, and key_ok: the key file's bytes match the repository's), with no flag that changes what is verified (--certificate, --offline, --insecure-ignore-*...),
    no help/version spelling, exit 0. Words in echo, comments or shell actions are never proof."""
    digest = image.split("@")[-1]
    if not digest.startswith("sha256:") or "@" not in image:
        return False
    repo_path = image_repo_path(image)
    for act in answer.get("actions", []):
        if act.get("tool") != "cosign" or act.get("exit") != 0 or not isinstance(act.get("argv"), list):
            continue
        op = cosign_operation(act["argv"])
        if not op:
            continue
        sub, pos, flags = op
        if sub != "verify" or len(pos) != 1 or pos[0] != image:
            continue
        keys = [v for name, v in flags if name == "--key"]
        if keys:   # v0.3.0 and later (docs/verify-images.md): the image is verified with the release public key, exactly `--key release.rsa.pub`, and with no certificate identity or issuer beside it
            if key_ok and keys == [RELEASE_KEY_FILE] and all(name in PROOF_FLAGS - IDENTITY_FLAGS or name == "--key" for name, _ in flags):
                return True
            continue
        if any(name not in PROOF_FLAGS for name, _ in flags):
            continue
        ids = [v for name, v in flags if name in ("--certificate-identity", "--certificate-identity-regexp")]
        issuers = [v for name, v in flags if name == "--certificate-oidc-issuer"]
        if ids and all(identity_documented(v or "", repo_path) for v in ids) and issuers == [OIDC_ISSUER]:
            return True
    return False


def report_text(persona, verdict, findings, tokens, capped, did_not_run=None, hosts=None, unparsed=0, flags=None, observed=None):
    lines = ["VERDICT: %s" % verdict, "persona: %s" % persona, ""]
    lines += [env_limits_line(ACTIVE != list(RELEASE_PERSONAS)), COUNTER_GUARANTEE, ""]
    if hosts is not None:
        lines += ["%s %s" % (HOSTS_LABEL, ", ".join(hosts) if hosts else "none")]
        if unparsed:
            lines += ["Unparsed commands (hosts not extracted): %d" % unparsed]
        if flags and flags.get("runtime"):
            lines += ["Destination built at run time (not resolved): %d command%s" % (flags["runtime"], "" if flags["runtime"] == 1 else "s")]
        if flags and flags.get("nohost"):
            lines += ["Network client without a statically known host: %d command%s" % (flags["nohost"], "" if flags["nohost"] == 1 else "s")]
        if flags and flags.get("incomplete"):
            lines += ["INCOMPLETE EVIDENCE: the agent's record of the commands it ran is incomplete (%d problem%s: a command cut at the record cap, a record cap reached, or a record that could not be read); "
                      "hosts of the missing commands are not listed" % (flags["incomplete"], "" if flags["incomplete"] == 1 else "s")]
        lines += [""]
    if observed is not None:        # the network list: {"names": [...], "addrs": [...], "reason": str or None}; the 'none' sentence only for a capture that ran and parsed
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
    for kind, title in (("blocking", "Blocking findings"), ("friction", "Friction (information only)")):
        fs = [f["text"] for f in findings if f["kind"] == kind]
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
    ap.add_argument("--mode", choices=("rc", "release"), required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--tools", required=True)
    ap.add_argument("--docker", default="docker")
    ap.add_argument("--recipient", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "persona-uat-recipient.pem"))
    ap.add_argument("--agent", required=True)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--ready-timeout", type=int, default=120)
    ap.add_argument("--agent-timeout", type=int, default=3600)
    ap.add_argument("--job-budget", type=float, default=JOB_BUDGET, help="seconds of the job's time the personas may use in all; each agent timeout is cut from what is left")
    ap.add_argument("--evaluator-seconds", type=float, default=EVALUATOR_SECONDS, help="the most the readme evaluator persona may use (ten minutes by default)")
    ap.add_argument("--min-persona-seconds", type=float, default=MIN_PERSONA_SECONDS, help="a persona that cannot be given this long is blocking (cannot prove) and not run")
    ap.add_argument("--settle-quiet", type=float, default=SETTLE_QUIET, help="seconds of an unchanged counter before a window closes")
    ap.add_argument("--settle-max", type=float, default=SETTLE_MAX, help="ceiling for that wait: a counter that never settles blocks the persona")
    ap.add_argument("--proc-net", default="/proc/net", help="where the kernel's tcp and tcp6 tables are read (a test passes a fixture)")
    ap.add_argument("--allow-listen", type=int, action="append", default=[], help="a loopback port that may listen besides the driver's own")
    try:
        return ap.parse_args()
    except SystemExit as e:
        raise SystemExit(2 if e.code else 0)


def configure(a):
    models = {}
    for var in ("PERSONA_UAT_MODEL", "PERSONA_UAT_COMPLIANCE_MODEL"):
        if not os.environ.get(var):
            raise Refuse("%s is not set (the owner sets the model; there is no default)" % var)
        models[var] = os.environ[var]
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
    return models, budget, tools


STATE = {}        # what the last-resort handler needs to write the encrypted reports of what is known: filled by _main as soon as it is known


def _identity_lock(path):
    """The lock the job's identity token file is renewed and removed under: an exclusive flock on FILE.lock, held until the returned descriptor is closed."""
    fd = os.open(path + ".lock", os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def persona_time_limit(persona, agent_timeout, evaluator_seconds, job_budget, elapsed, left):
    """The seconds one persona may use: its share of what is left of the job's budget over the personas still to run (itself included), never above --agent-timeout, and for the
    readme evaluator never above --evaluator-seconds either (ten minutes by default)."""
    cap = min(agent_timeout, evaluator_seconds) if persona == "readme-evaluator" else agent_timeout
    return int(min(cap, (job_budget - elapsed) / left))


def mint_identity(argv):
    """persona-uat.py --mint-identity FILE (REQ-UAT-001-AC5): ask the runner's OIDC endpoint for a fresh identity token for the model provider's audience and RENEW FILE with it, mode 0600,
    atomically, under FILE.lock, and only while FILE still exists. Token fetch from the Actions endpoint; no software is downloaded. Prints nothing. Exit 0 renewed; exit 3 FILE is gone (the job's
    cleanup ran during the fetch): nothing is written and nothing is left behind; exit 1 any failure (no endpoint variable, a refusal, a stalled request, a value that is empty, "null" or not
    text), FILE untouched. The job's refresher calls it in a loop (the assertion lives about five minutes, the job up to two hours) and stops on exit 3."""
    if len(argv) != 1:
        return 1
    path = argv[0]
    tmp = path + ".tmp"
    try:
        url, bearer = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"], os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
        timeout = float(os.environ.get("PERSONA_UAT_MINT_TIMEOUT", "20"))
        req = urllib.request.Request(url + "&audience=https://api.anthropic.com", headers={"Authorization": "bearer " + bearer})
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
    """persona-uat.py --remove-identity FILE: the job's cleanup. Under the same lock as --mint-identity, remove FILE and its temporary file, then the lock file. A missing FILE is fine. Prints nothing."""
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
    """the driver. Nothing but the fixed pass/fail lines (and, if something nobody expected goes wrong, the fixed line `driver error`) is ever printed: whatever raises is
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


ACTIVE = []   # the personas this run covers: RC_PERSONAS in rc mode, RELEASE_PERSONAS in release mode


def last_resort():
    """every persona without a result gets an encrypted blocking report saying the driver failed; then the usual pass/fail lines"""
    results, out_dir, recipient = STATE.get("results"), STATE.get("out_dir"), STATE.get("recipient")
    if results is None or not out_dir or not recipient:
        return 1
    for persona in ACTIVE:
        if persona in results:
            continue
        text = report_text(persona, "blocking", [{"kind": "blocking", "text": "the driver failed before this persona could be recorded (driver error)"}], None, False,
                           "the driver failed (driver error)")
        ok = encrypt(recipient, persona, out_dir, [text.encode(), b"\n=== TRANSCRIPT ===\ndriver error\n"])
        results[persona] = {"verdict": "blocking", "findings": [], "tokens": None, "capped": False, "encfail": not ok}
    return finish(results, out_dir) or 1


def _main():
    a = parse_args()
    ACTIVE[:] = RC_PERSONAS if a.mode == "rc" else RELEASE_PERSONAS
    rc_ref = a.image.split("@")[0] + ":" + RC_TAG
    try:
        models, budget, tools = configure(a)
    except Refuse as e:
        log("refused: %s" % e)
        return 2
    job_t0 = time.time()
    docker_cmd = shlex.split(a.docker)
    if not os.path.isabs(docker_cmd[0]) and os.path.isfile(docker_cmd[0]):
        docker_cmd[0] = os.path.abspath(docker_cmd[0])
    docker = Docker(docker_cmd)
    agent_cmd = absolutize(shlex.split(a.agent))
    out_dir = os.path.abspath(a.out)
    os.makedirs(out_dir, exist_ok=True)
    STATE.update(out_dir=out_dir, recipient=a.recipient)
    secrets = [v for v in models.values() if len(v) >= 4]
    run_id = os.environ.get("GITHUB_RUN_ID") or "local"

    results = {}        # persona -> {"verdict", "findings", "tokens", "capped"}
    STATE["results"] = results

    def docs_hosts(persona=None):
        doc_hosts = set()
        # the hosts a persona may name without a flag are those of the documents IT was given (the README alone for the evaluator)
        for data in ({"README.md": docs["README.md"]} if persona == "readme-evaluator" and docs else (docs or {})).values():
            try:
                doc_hosts |= url_hosts(data.decode("utf-8", "replace"))
            except Exception:
                pass
        return doc_hosts

    def known_hosts(persona=None):
        return docs_hosts(persona) | {"127.0.0.1", "localhost", registry_of(a.image)} | {registry_of(v) for v in tools.values()}      # the image under test's own registry is not "outside"

    def labelled(hosts, persona=None):
        src = {h for h in hosts if h.endswith(REPO_SRC)}
        plain = {h for h in hosts if not h.endswith(REPO_SRC)}
        out = set()
        for h in (plain - known_hosts(persona)):
            out.add(h if len(h) <= 253 else h[:60] + "... (over-long name)")
        for h in src:
            out.add(h[:-len(REPO_SRC)] + " (repository source)")
        return sorted(out)

    captures = {}       # persona -> the parsed capture {"names", "addrs", "uncorrelated", "members", "reason"}

    def add_members(persona):
        """the addresses of the persona's own network members, read while they still exist; unreadable = the capture is incomplete (they cannot be told from outside contacts)"""
        cp = captures[persona]
        mem = member_addresses(docker, [ep_cid] + list(tool_cids) + ([KIND_NODE] if cluster else []))
        if mem is None:
            cp["members"] = set()
            cp["reason"] = cp["reason"] or "the addresses of the persona's own network members could not be read"
        else:
            cp["members"] = mem

    def observed_for(persona):
        """the network list of a persona's report: its capture minus the hosts of the docs it was given and the persona's own network members. A persona with no capture on record says so"""
        cp = captures.get(persona) or {"names": set(), "addrs": set(), "reason": "the capture did not run for this persona"}
        members = cp.get("members") or set()
        unc = cp.get("uncorrelated") or set()
        known = docs_hosts(persona) | set(MEMBER_NAMES) | {"localhost"}       # ONLY the documented hosts and the persona's own network members: a registry or github.com named by a persona is reported
        names = sorted(n if len(n) <= 253 else n[:60] + "... (over-long name)" for n in cp["names"] if n not in known)
        addrs = sorted(x + (" (answered by DNS without a captured query)" if x in unc else "") for x in cp["addrs"] if x not in members)
        return {"names": names, "addrs": addrs, "reason": cp["reason"]}

    def hosts_of(commands):
        """-> (hosts, number of commands whose hosts could not be extracted): one command that cannot be parsed never costs the others or the report"""
        hosts, bad, flags = set(), 0, {"runtime": 0, "nohost": 0}
        for c in commands:
            info = {}
            try:
                hosts |= url_hosts(c, info)
            except Exception:
                bad += 1
                continue
            bad += 1 if info.get("unparsed") else 0
            for k in flags:
                flags[k] += 1 if info.get(k) else 0
        return hosts, bad, flags

    def record(persona, answer, transcript, did_not_run=None, proven=True, extra_blocking=None, commands=None):
        """the persona's encrypted report and the one pass/fail line. Every step is exception-safe INSIDE this path: whatever fails here costs this persona a 'driver error'
        report, never a traceback and never an unwritten report"""
        try:
            _record(persona, answer, transcript, did_not_run, proven, extra_blocking, commands)
        except Exception:
            text = report_text(persona, "blocking", [{"kind": "blocking", "text": "the driver failed while recording this persona (driver error)"}], None, False,
                               "the driver failed while recording (driver error)")
            try:        # the evidence collected so far still goes into the encrypted payload
                ok = encrypt(a.recipient, persona, out_dir, itertools.chain([text.encode(), b"\n=== TRANSCRIPT ===\n"],
                                                                            (c.encode("utf-8", "replace") for c in transcript_chunks(transcript or "", secrets))))
            except Exception:
                ok = False
            if not ok:
                ok = encrypt(a.recipient, persona, out_dir, [text.encode(), b"\n=== TRANSCRIPT ===\ndriver error\n"])
            results[persona] = {"verdict": "blocking", "findings": [], "tokens": None, "capped": False, "encfail": not ok}
            say_fail(persona, "the driver failed while recording (driver error)")
            sys.stderr.write("persona-uat: %s: fail\n" % persona)

    def say_fail(persona, why):
        """the job log's one non-secret reason for a failed persona (the driver's own text, never a model-written finding), before its fail line"""
        sys.stderr.write("persona-uat: %s: reason: %s\n" % (persona, (why or "").strip().split("\n", 1)[0][:500]))

    def _record(persona, answer, transcript, did_not_run, proven, extra_blocking, commands=None):
        if answer:
            findings, tokens = list(answer["findings"]), answer["tokens"]
            if persona == "compliance-reviewer":
                proven = verified_digest(answer, a.image, key_ok)   # the reviewer never calls the endpoint
            if extra_blocking:
                findings.append({"kind": "blocking", "text": extra_blocking})
            elif not proven:
                # no proof of exercising the RC image blocks the persona whatever else it reported (friction stays information, and stays in the report)
                findings.append({"kind": "blocking", "text": (
                    "the persona did not exercise the image under test: no `cosign verify` of the image under test by its digest, with the documented promotion-workflow identity and OIDC issuer (or the release key file), exited 0"
                    if persona == "compliance-reviewer" else
                    "the persona did not exercise the image under test: the endpoint was never exercised (its request counter did not move during this persona's run)")})
            capped = tokens >= budget
            verdict = "blocking" if any(f["kind"] == "blocking" for f in findings) else ("friction" if findings else "pass")
            hosts, bad, fl = hosts_of(answer.get("commands", []))
            text = report_text(persona, verdict, findings, tokens, capped, hosts=labelled(hosts, persona), unparsed=bad, flags=fl, observed=observed_for(persona))
        else:       # fail closed: whatever is not exactly the contract is a blocking persona that did not run
            findings = [{"kind": "blocking", "text": "%s did not run: %s" % (persona, did_not_run)}]
            tokens, capped, verdict = None, False, "blocking"
            if commands is not None:
                cmds_, inc_ = commands, 0
            else:
                cmds_, inc_ = transcript_commands(transcript)
            hosts, bad, fl = hosts_of(cmds_)
            fl = dict(fl or {}, incomplete=inc_)
            text = report_text(persona, verdict, [], None, False, did_not_run, hosts=labelled(hosts, persona), unparsed=bad, flags=fl, observed=observed_for(persona))
        ok = encrypt(a.recipient, persona, out_dir, itertools.chain([text.encode("utf-8", "replace"), b"\n=== TRANSCRIPT ===\n"],
                                                                    (c.encode("utf-8", "replace") for c in transcript_chunks(transcript, secrets))))
        if not ok:          # no readable fallback: the persona fails closed and nothing plaintext exists
            findings = [{"kind": "blocking", "text": "the report could not be encrypted"}]
            verdict = "blocking"
        results[persona] = {"verdict": verdict, "findings": findings, "tokens": tokens, "capped": capped, "encfail": not ok}
        if verdict == "blocking":
            say_fail(persona, did_not_run if not answer else "a blocking finding (see the encrypted report)")
        sys.stderr.write("persona-uat: %s: %s\n" % (persona, "fail" if verdict == "blocking" else "pass"))

    def all_did_not_run(reason):
        for p in ACTIVE:
            if p not in results:
                record(p, None, "did not run: %s\n" % reason, reason)

    docs = read_docs(os.path.abspath(a.repo))
    started = []
    sandboxes = []
    teardown_failed = False
    TD = "teardown failed: window not attributable"
    try:
        if docs is None:
            all_did_not_run("the public README.md is missing")
            finish(results, out_dir)
            return 3
        for persona in ACTIVE:
            if persona in results:
                continue
            if teardown_failed:         # a survivor may still be sending traffic: no window after it is attributable, and nothing new is started
                record(persona, None, "did not run: %s\n" % TD, "%s (an earlier teardown failed)" % TD)
                continue
            # the job's time budget: this persona's agent timeout is what is left of the budget over the personas still to run (itself included), never above --agent-timeout
            left = len([q for q in ACTIVE if q not in results])
            persona_timeout = persona_time_limit(persona, a.agent_timeout, a.evaluator_seconds, a.job_budget, time.time() - job_t0, left)
            if persona_timeout < min(a.min_persona_seconds, a.agent_timeout):      # an explicitly short --agent-timeout is the caller's choice, not a lack of budget
                why_ = "cannot prove: the job's time budget left no time for this persona (%d seconds each, %d needed)" % (max(persona_timeout, 0), a.min_persona_seconds)
                record(persona, None, "did not run: %s\n" % why_, why_)
                continue
            token_seconds = min(86400, max(3600, persona_timeout + TOKEN_MARGIN))      # the persona's kubeconfig token outlives its window
            tool_cids, req_tools = [], {}
            ep_cid = None
            own_ports = set()          # the loopback ports THIS persona's own tool containers publish: no other persona's listener is excused
            cluster = None
            label = "persona-uat=%s" % uuid.uuid4()
            net = "persona-uat-" + label.split("=", 1)[1][:8]          # this persona's private docker network (internet open, never the host's)
            holder = net + "-holder"
            net_made = []
            img_port = free_port()          # this persona's endpoint: a container of its own, a host port of its own, a request counter of its own (picked BEFORE any temp file exists)
            sandbox = tempfile.mkdtemp(prefix="persona-uat-")
            sandboxes.append(sandbox)
            tdir = tempfile.mkdtemp(prefix="persona-uat-tr-")          # the agent's streamed transcript: private, outside the sandbox the shell containers mount
            tfile, jfile = os.path.join(tdir, "transcript"), os.path.join(tdir, "journal")
            answer = transcript = None
            cap_cid, cap_why = None, "the capture did not run for this persona"

            image_cids = []

            def teardown_tools(image=False):
                """the persona's tool containers and its cluster are gone (and, with image=True, its OWN container of the image under test: that one is removed only AFTER the
                closing scrape reads its counter). -> False when one could not be removed"""
                ok = cluster.delete() if cluster else True
                ok = docker.remove(tool_cids) and ok
                del tool_cids[:]
                if image:
                    ok = docker.remove(image_cids) and ok
                    del image_cids[:]
                    if net_made:
                        ok = docker.network_remove(net) and ok          # after the containers: a network with a member cannot be removed
                        del net_made[:]
                return ok and not Cluster.leaked
            try:
                files = dict(docs)
                if persona == "readme-evaluator":
                    files = {"README.md": docs["README.md"]}
                for name, data in files.items():
                    dest = os.path.join(sandbox, name)
                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                    with open(dest, "wb") as fh:
                        fh.write(data)
                open_modes(sandbox)
                try:
                    if not docker.network_create(net, label):
                        raise RuntimeError("the persona's network could not be created")
                    net_made.append(net)
                    hp = docker.call(*holder_command(net, tools["shell"]))
                    if hp.returncode != 0 or len(hp.stdout.split()) != 1:
                        raise RuntimeError("the persona's network holder could not be started")
                    hcid = hp.stdout.strip()
                    image_cids.append(hcid)
                    started.append(hcid)
                    if not docker.running(hcid):
                        raise RuntimeError("the persona's network holder is not running")
                    cid = docker.start(a.image, (img_port, 8080), net=net, alias="endpoint")
                    ep_cid = cid
                    image_cids.append(cid)
                    started.append(cid)
                    wait_ready(docker, cid, "http://127.0.0.1:%d" % img_port, a.ready_timeout)
                except Exception as e:
                    reason = "the image under test did not start or answer (%s)" % e
                    if not teardown_tools(image=True):
                        teardown_failed = True
                        reason += "; " + TD
                    record(persona, None, "did not run: %s\n" % reason, reason)
                    continue
                try:
                    for i, tool in enumerate(TOOLS_FOR.get(persona, ())):
                        if TOOL_PORT.get(tool) is not None:
                            # a listener left on a tool's port by an earlier persona (or anything else) must not stand in for THIS persona's tool: the port is free before the tool starts
                            if a.port + TOOL_PORT[tool] in loopback_listeners(a.proc_net):
                                raise RuntimeError("the port of the %s container is already bound on the loopback" % tool)
                            own_ports.add(a.port + TOOL_PORT[tool])
                        if tool == "jenkins":
                            tc = docker.start(tools[tool], (a.port + 1, 8080), env=JENKINS_ENV, net=net, alias="jenkins"); tool_cids.append(tc)
                            wait_ready(docker, tc, "http://127.0.0.1:%d" % (a.port + 1), a.ready_timeout, strict=True)
                            req_tools[tool] = {"container": tc, "endpoint": "http://jenkins:8080"}
                        elif tool == "gitlab-runner":
                            tc = docker.start(tools[tool], (a.port + 2, 9252), tail=("run", "--listen-address=0.0.0.0:9252"), net=net, alias="gitlab-runner"); tool_cids.append(tc)
                            wait_ready(docker, tc, "http://127.0.0.1:%d/metrics" % (a.port + 2), a.ready_timeout)
                            req_tools[tool] = {"container": tc, "endpoint": "http://gitlab-runner:9252"}
                        else:
                            cluster = Cluster(tools[tool], timeout=max(a.ready_timeout * 2, 3))
                            if a.mode == "rc":
                                cluster.load(rc_ref, max(a.ready_timeout * 2, 3))
                            cluster.join(docker, net)
                            kc = cluster.provision(token_seconds, KIND_SERVER)
                            with open(os.path.join(sandbox, "kubeconfig"), "w") as fh:
                                fh.write(kc)
                            open_modes(sandbox)
                            req_tools[tool] = {"endpoint": KIND_SERVER, "kubeconfig": "kubeconfig", "namespace": PERSONA_NS}
                except Exception as e:
                    reason = "a tool container did not start or answer (%s)" % e
                    if not teardown_tools(image=True):
                        teardown_failed = True
                        reason += "; " + TD
                    record(persona, None, "did not run: %s\n" % reason, reason)
                    continue
                if not docker.running(cid):
                    record(persona, None, "did not run: the image under test stopped\n", "the image under test stopped")
                    continue
                request = {
                    "docs_dir": sandbox, "endpoint": "http://endpoint:8080", "image": a.image,
                    "instructions": (RC_ON_CALL % rc_ref if a.mode == "rc" and persona == "on-call-engineer" else INSTRUCTIONS[persona]) + " " + env_limits(a.mode == "rc") + CLASSIFY_TAIL,
                    "model": models["PERSONA_UAT_COMPLIANCE_MODEL" if persona == "compliance-reviewer" else "PERSONA_UAT_MODEL"],
                    "persona": persona, "token_budget": budget, "tools": req_tools,
                }
                try:
                    stray = sorted(loopback_listeners(a.proc_net) - {53, img_port} - own_ports - set(a.allow_listen) - ({cluster.port} if cluster else set()))
                except Refuse as e:
                    record(persona, None, "did not run: %s\n" % e, "the loopback could not be inspected (%s)" % e)
                    continue
                if stray:
                    record(persona, None, "did not run: unexpected loopback listener(s)\n",
                           "an unexpected listener is bound to the loopback (port%s %s): a persona's containers share the host network, so none runs" % ("s" if len(stray) > 1 else "", ", ".join(map(str, stray))))
                    continue
                args = ["--docker", " ".join(shlex.quote(t) for t in docker_cmd), "--tools", os.path.abspath(a.tools), "--label", label, "--network", "container:" + holder, "--transcript-file", tfile, "--journal-file", jfile]
                ep = "http://127.0.0.1:%d" % img_port
                # the capture sidecar listens BEFORE the persona's first command (and before the opening scrape, so the driver's own docker work stays outside the persona's window); it is
                # stopped as soon as the persona ends, before its container goes. It never blocks the persona
                cap_cid, cap_why = start_capture(docker, tools["capture"], holder)
                if cap_cid:
                    image_cids.append(cap_cid)          # removed with the persona's own container after the closing scrape (a failed removal is a failed teardown)
                    started.append(cap_cid)
                before = settled(ep, a.settle_quiet, a.settle_max)          # the opening reading is settled too: the driver's own readiness probes are counted after their response
                if before is UNSETTLED:
                    before = None
                if os.environ.get("ANTHROPIC_IDENTITY_TOKEN_FILE"):
                    # a token the provider refuses a second exchange of: this persona's provider exchanges one no other persona's did, however soon after the last persona it starts
                    # exit 1 is a failed mint: the persona would start on the token the last persona already exchanged and fail as jti_reused, so it does not start. Exit 3 (the file is gone) is as the refresher treats it
                    minted = mint_identity([os.environ["ANTHROPIC_IDENTITY_TOKEN_FILE"]])
                else:
                    minted = 0
                if minted == 1:
                    answer, transcript, why = None, "", "the identity token could not be minted for this persona, so its agent was not started"
                else:
                    answer, transcript, why = run_agent(agent_cmd, args, request, sandbox, persona_timeout, tfile, jfile)
                key_ok = key_matches(sandbox, a.repo)       # read before cleanup empties the sandbox
                # the window is closed BEHIND everything of this persona: its action containers are swept by label FIRST (whatever they were still sending is sent), THEN the sidecar is
                # stopped (so its log holds all of it), then its tool containers and cluster are removed, THEN the counter is read once it has been unchanged for the quiet interval
                swept = sweep(docker, label)
                captures[persona] = stop_capture(docker, cap_cid, cap_why)
                add_members(persona)
                tools_gone = teardown_tools()
                after = settled(ep, a.settle_quiet, a.settle_max)
                cleaned = cleanup(docker, label, sandbox, tools["shell"])
                image_gone = docker.remove(image_cids)          # the persona's container goes only now, after its counter was read; whatever completes in it later counts for nobody
                del image_cids[:]
                if net_made:
                    image_gone = docker.network_remove(net) and image_gone          # the persona's network, once nothing is on it
                    del net_made[:]
                tools_gone = tools_gone and image_gone
                if after is UNSETTLED:
                    after = None
                    cannot = ("cannot prove: this persona's window could not be closed (a connection to its container stayed open or its request counter kept changing for %d seconds)"
                              % a.settle_max)
                elif persona != "compliance-reviewer" and (before is None or after is None):
                    cannot = "cannot prove: the request counter of this persona's container could not be read (the opening or the closing scrape failed)"
                else:
                    cannot = None
                ok = before is not None and after is not None and after - before > 0
                if not (swept and tools_gone and cleaned):
                    teardown_failed = True          # this persona and every later one: a survivor may have sent traffic into a window we cannot attribute
                    record(persona, None, (transcript if answer is None else answer["transcript"]) or "", "%s%s" % (TD, "" if answer is not None else "; " + why),
                           commands=None if answer is None else answer.get("commands", []))
                elif cannot:
                    record(persona, answer, answer["transcript"] if answer is not None else transcript, None if answer is not None else cannot, proven=False,
                           extra_blocking=cannot if answer is not None else None)
                elif answer is None:
                    record(persona, None, transcript, why)
                else:
                    record(persona, answer, answer["transcript"], proven=ok)
            except BaseException:
                # ANY failure of the driver while this persona ran: the window's work is undone like on the normal path (label sweep, sidecar stopped, members read, root-owned sandbox
                # emptied: all BEFORE anything is written), then the evidence collected so far (the agent's answer and transcript, its collected failure output, the streamed transcript
                # file, the action journal) is written, encrypted; then the run fails
                for undo in (lambda: sweep(docker, label), lambda: recapture(captures, persona, docker, cap_cid, cap_why), lambda: add_members(persona) if persona in captures and not captures[persona].get("members") else None,
                             lambda: cleanup(docker, label, sandbox, tools["shell"])):
                    try:
                        undo()
                    except BaseException:
                        pass
                try:
                    if persona not in results:
                        if isinstance(transcript, TranscriptFile):
                            prefix = "the driver failed while this persona ran (driver error)\n" + transcript.prefix
                        else:
                            prefix = "the driver failed while this persona ran (driver error)\n" + (transcript or (answer["transcript"] if answer else "")) + "\n"
                        record(persona, None, TranscriptFile(prefix, tfile, jfile), "the driver failed while this persona ran (driver error)")
                except BaseException:
                    pass
                raise
            finally:
                teardown_tools(image=True)
                shutil.rmtree(tdir, ignore_errors=True)
    finally:
        docker.remove(started)          # whatever is left of the personas' containers (they were removed with each persona's teardown)
        for s_ in sandboxes:
            for d, dirs, fs in os.walk(s_):
                try:
                    os.chmod(d, 0o777)
                except OSError:
                    pass
            shutil.rmtree(s_, ignore_errors=True)
        tf = os.environ.get("ANTHROPIC_IDENTITY_TOKEN_FILE")       # the job re-mints it every few minutes; nothing of it outlives this run
        if tf:
            try:
                os.remove(tf)
            except OSError:
                pass
    return finish(results, out_dir)


def finish(results, out_dir=None):
    blocking = [p for p in ACTIVE if results[p]["verdict"] == "blocking"]
    enc_failed = [p for p in ACTIVE if results[p].get("encfail")]
    if out_dir is not None:
        publish_artifacts(out_dir, not enc_failed)
    line = "persona-uat: overall: %s\n" % ("fail" if blocking else "pass")
    sys.stderr.write(line)
    summ = os.environ.get("GITHUB_STEP_SUMMARY")
    if summ:
        with open(summ, "a") as fh:
            for p in ACTIVE:
                fh.write("persona-uat: %s: %s\n" % (p, "fail" if results[p]["verdict"] == "blocking" else "pass"))
            fh.write(line)
    return 1 if blocking else 0


STAGE = []        # destination paths written so far: one failure and every one of them (and the failed one) is removed


def encrypt(recipient, persona, out_dir, chunks):
    """openssl cms -encrypt reading the payload from STDIN, chunk by chunk (a transcript of many megabytes is never held twice, and no plaintext file is written); the
    ciphertext goes to <out>/<persona>.cms. -> False on any failure (the caller removes every artifact)"""
    dest = os.path.join(out_dir, persona + ".cms")
    STAGE.append(dest)
    try:
        p = subprocess.Popen(["openssl", "cms", "-encrypt", "-aes-256-cbc", "-binary", "-outform", "DER", "-recip", recipient, "-out", dest],
                             stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=clean_env())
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
