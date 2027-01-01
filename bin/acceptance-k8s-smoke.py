"""bin/acceptance-k8s-smoke.py: the Kubernetes suite's smoke test (REQ-DEPLOY-003-AC1). Runs the port-forward and
then each command as docs/kubernetes.md publishes them, and compares each command's output with its `# -> ...` value."""
import shlex
import signal
import subprocess

doc = open("docs/kubernetes.md").read()
section = doc[doc.index("### First: a smoke test with nothing exposed"):]


def commands(block):
    text = block.partition("```")[0].replace("\\\n", " ")
    return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]


port_forward_block, smoke_block = section.split("```sh\n")[1:3]
[port_forward] = commands(port_forward_block)


def timed_out(signum, frame):
    raise SystemExit(f"::error::the documented command forwarded no port within 30 seconds: {port_forward}")


signal.signal(signal.SIGALRM, timed_out)
forward = subprocess.Popen(shlex.split(port_forward), stdout=subprocess.PIPE, text=True)
try:
    signal.alarm(30)
    if not forward.stdout.readline().startswith("Forwarding from"):
        raise SystemExit(f"::error::the documented command forwarded no port: {port_forward}")
    signal.alarm(0)
    for command in commands(smoke_block):
        print("=== " + command, flush=True)
        run = subprocess.run(["bash", "-o", "pipefail", "-c", command], stdout=subprocess.PIPE, text=True, timeout=60)
        _, arrow, expected = command.partition("# -> ")
        got = run.stdout.rstrip("\n")
        if arrow and got != expected.split()[0]:
            raise SystemExit(f"::error::documented smoke command failed: [{command}] "
                             f"got [{got}] want [{expected.split()[0]}]")
        if not arrow and run.returncode != 0:
            raise SystemExit(f"::error::documented smoke command failed: [{command}]")
finally:
    forward.kill()
