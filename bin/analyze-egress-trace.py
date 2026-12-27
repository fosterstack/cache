#!/usr/bin/env python3
"""Analyze a candidate's strace (`strace -ff -v -e trace=network`, the per-thread files joined) for any
OUTBOUND network attempt, for the no-outbound privacy acceptance (REQ-PRIV-001-AC1).

Usage: analyze-egress-trace.py <strace-file> <allowed-addr>...

Prints one line per violation to stdout:
    DNS <syscall> <dst>:<port>     - a name-resolution attempt (port 53)
    OUT <syscall> <dst>:<port>     - an outbound attempt to a non-allowed dst
Exit 0 with no output = clean. Exit 1 = a violation OR an unusable trace
(fail closed): an empty/garbage trace, or an outbound syscall carrying an
AF_INET/AF_INET6 family whose destination cannot be parsed, is NOT
evidence of "no attempts".

The return status is deliberately ignored: a kernel-rejected attempt
(ENETUNREACH/EPERM/...) is still a forbidden attempt. Inbound server
operations (bind/listen/accept/recv*) are not outbound initiation and only
show that the trace is a real, usable strace.
"""
import re
import sys

# Syscalls that initiate outbound traffic / name resolution.
OUTBOUND = ("connect", "sendto", "sendmsg", "sendmmsg")
# Any recognized network syscall (proves the trace is a usable strace).
NET_SYSCALLS = OUTBOUND + ("socket", "bind", "listen", "accept", "accept4",
                           "recvfrom", "recvmsg", "recvmmsg", "getsockname",
                           "getpeername", "setsockopt", "getsockopt")

# A strace line looks like:  name(args...) = ret
SYSCALL_RE = re.compile(r'^([a-z_][a-z0-9_]*)\(')
IPV4_RE = re.compile(r'inet_addr\("([0-9.]+)"\)')  # inet_addr("10.0.0.1"), not inet_addr(addr)
IPV6_RE = re.compile(r'inet_pton\(AF_INET6,\s*"([0-9A-Fa-f:.]+)"')  # inet_pton(AF_INET6, "fd00::2"), not "fe80::1%eth0"
PORT_RE = re.compile(r'htons\((\d+)\)')  # htons(53), not htons(PORT)


def syscall_name(line):
    m = SYSCALL_RE.match(line.strip())
    return m.group(1) if m else None


def destinations_in(segment):
    """Return (addr, port) for one sockaddr segment, or (None, None) if the
    family is AF_INET(6) but no literal address is parseable."""
    v4 = IPV4_RE.search(segment)
    v6 = IPV6_RE.search(segment)
    addr = v4.group(1) if v4 else (v6.group(1) if v6 else None)
    p = PORT_RE.search(segment)
    port = p.group(1) if p else ""
    return addr, port


def main():
    if len(sys.argv) < 2:
        sys.stderr.write("usage: analyze-egress-trace.py <strace-file> <allowed-addr>...\n")
        sys.exit(2)
    path = sys.argv[1]
    allowed = {"127.0.0.1", "::1", *sys.argv[2:]}

    try:
        raw = open(path, encoding="utf-8", errors="replace").read()
    except OSError as e:
        sys.stderr.write(f"::error::candidate trace {path} unreadable: {e}\n")
        sys.exit(1)
    if not raw.strip():
        sys.stderr.write(f"::error::candidate trace {path} is empty (tracer failure) - not evidence of no attempts\n")
        sys.exit(1)

    saw_net = False
    violations = []
    for line in raw.splitlines():
        name = syscall_name(line)
        if name is None:
            continue
        if name in NET_SYSCALLS:
            saw_net = True
        if name not in OUTBOUND:
            continue
        # Split the line into per-sockaddr segments so a sendmmsg with
        # several msg_name blocks yields one destination each.
        # an outbound call with no AF_INET(6) sockaddr (e.g. AF_UNIX/AF_NETLINK) has no segment
        for segment in line.split("sa_family=AF_INET")[1:]:
            addr, port = destinations_in(segment)
            if addr is None:
                # An AF_INET/AF_INET6 outbound attempt whose destination we
                # cannot parse: fail closed rather than skip it.
                sys.stderr.write(f"::error::candidate trace has an AF_INET(6) {name} whose destination could not be "
                                 f"parsed - refusing to treat an unreadable attempt as clean: {line.strip()[:200]}\n")
                sys.exit(1)
            if port == "53":
                violations.append(f"DNS {name} {addr}:{port}")
            elif addr not in allowed:
                violations.append(f"OUT {name} {addr}:{port}")
            # addr in allowed and port != 53 -> loopback/self, allowed

    if not saw_net:
        # A real strace of a serving cache always contains socket/bind/
        # listen/accept; a trace with none is garbage or a tracer failure.
        sys.stderr.write(f"::error::candidate trace {path} contains no recognizable network syscalls - "
                         "unusable trace, failing closed\n")
        sys.exit(1)

    if violations:
        for v in violations:
            print(v)
        sys.exit(1)


if __name__ == "__main__":
    main()
