#!/usr/bin/env bash
# bin/acceptance-egress.sh: the no-phone-home suite (REQ-PRIV-001-AC1). REF is the candidate image to run.
# The candidate runs under a static strace as its entrypoint while a tcpdump sidecar captures its network namespace:
# a denied connect() emits no packet, so packet evidence and syscall evidence are both needed. The attempt is
# forbidden, so a call's return status is never read. Missing or unusable evidence fails closed.
#
# Runner ubuntu-24.04 20261129.29.1 (its published list, read 2026-12-09): lists gcc 4:13.2.0-7ubuntu1,
# make 4.3-4.1build2, xz-utils, wget, file, dnsutils, netcat and iputils-ping; it has no line for strace, tcpdump,
# tshark or libc6-dev (the static libc). So the static strace is built in the gcc image below, and tshark,
# tcpdump and the in-netns dig, nc and ping come from the netshoot image: they run inside the candidate's
# network namespace.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/acceptance-err-trap.sh"

GCC=gcc:14.3.0-bookworm@sha256:5e927c284bf55a7dc796262e311a0703344f62f41f5621eb56843111b1d37e15
STRACE_VER=6.9
# SHA256 of https://github.com/strace/strace/releases/download/v${STRACE_VER}/strace-${STRACE_VER}.tar.xz; its sha512
# equals Alpine 3.20's strace-6.9 sha512
STRACE_SHA256='da189e990a82e3ca3a5a4631012f7ecfd489dab459854d82d8caf6a865c1356a'
TRACE_BIN=$SCRATCH/strace-bin   # the static strace, mounted read-only into the candidate
TRACE_OUT=$SCRATCH/traces       # the traces and captures the containers write
TRACE_FLAGS=(-ff -v -e trace=network -yy -qq)
CANDIDATE_ENTRYPOINT=/usr/bin/fscache

fail() { echo "::error::$*" >&2; exit 1; }

get_static_strace() {
  mkdir -p "$TRACE_BIN" "$TRACE_OUT"
  chmod 0777 "$TRACE_OUT"
  docker run --rm -v "$TRACE_BIN":/out -e V="$STRACE_VER" -e SUM="$STRACE_SHA256" "$GCC" sh -euc '
    cd /tmp
    wget -q -O "strace-${V}.tar.xz" "https://github.com/strace/strace/releases/download/v${V}/strace-${V}.tar.xz"
    echo "${SUM}  strace-${V}.tar.xz" | sha256sum -c -
    tar -xf "strace-${V}.tar.xz"
    cd "strace-${V}"
    ./configure --disable-mpers LDFLAGS="-static -pthread" >/dev/null
    make -j"$(nproc)" >/dev/null
    cp src/strace /out/strace
    chmod 0755 /out/strace
  ' || fail "static strace build failed (checksum mismatch or build error) - failing closed"
  [ -s "$TRACE_BIN/strace" ] || fail "static strace binary not produced - failing closed"
  echo "static tracer ready"
}

# analyze_pcap <label> <own_ip> <own_ip6>
# Writes $SCRATCH/<label>.packets (every packet) and .flagged: each packet on port 53, and each the server itself sent,
# UDP or TCP SYN, to anything but loopback and the netns's own IP: no gateway or private range is exempt.
# Any tool or parse failure, or a capture with no packet, fails.
analyze_pcap() {
  local label="$1" own="$2" own6="$3"
  local pcap="$TRACE_OUT/$1.pcap" packets="$SCRATCH/$1.packets"
  [ -s "$pcap" ] || { echo "::error::${label}: capture ${pcap} missing or empty (monitor failure)" >&2; return 1; }
  if ! docker run --rm -v "$TRACE_OUT":/caps "$NETSHOOT" tshark -r "/caps/${label}.pcap" -T fields -E separator='|' \
    -e ip.src -e ip.dst -e ipv6.src -e ipv6.dst -e tcp.dstport -e udp.dstport -e tcp.srcport -e udp.srcport \
    -e tcp.flags.syn -e tcp.flags.ack 2>/dev/null > "$packets"; then
    echo "::error::${label}: tshark could not read ${pcap} (parser failure)" >&2
    return 1
  fi
  [ -s "$packets" ] || { echo "::error::${label}: capture contained zero packets (monitor blind)" >&2; return 1; }
  awk -F'|' -v allowed="127.0.0.1 ::1 ${own} ${own6}" '
    BEGIN { split(allowed, a, " "); for (i in a) ok[a[i]] = 1 }
    {
      src = ($1 != "" ? $1 : $3)
      dst = ($2 != "" ? $2 : $4)
      dns = ($5 == 53 || $6 == 53 || $7 == 53 || $8 == 53)
      if (dns) print "DNS " src " > " dst
      if (!(src in ok)) next        # not server-originated (inbound) - ignore
      if (dst in ok) next           # loopback / self - the only allowed in-band path
      if ($9 == "True" && $10 == "False") print "TCP " src " > " dst ":" $5
      else if ($6 != "" && !dns) print "UDP " src " > " dst ":" $6
    }' "$packets" > "$SCRATCH/${label}.flagged"
}

wait_for_tcpdump() {
  local cname="$1" label="$2" t=0
  until docker exec "$cname" pgrep -x tcpdump >/dev/null 2>&1; do
    t=$((t + 1))
    if [ "$t" -ge 20 ]; then
      echo "::error::${label}: tcpdump never started on the shared netns (monitor failure)" >&2
      return 1
    fi
    sleep 1
  done
}

# Brings up the netns owner (no published host port) and the capture sidecar, and waits for the capture to run
# before any server exists. Sets OWN_IP and OWN_IP6 for the shared netns.
start_stack() {
  local label="$1" net="$2"
  docker rm -f "fscache-net-${label}" "fscache-tap-${label}" "fscache-cand-${label}" >/dev/null 2>&1 || true
  docker run -d --name "fscache-net-${label}" --network "$net" "$NETSHOOT" sleep infinity >/dev/null
  OWN_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "fscache-net-${label}")
  OWN_IP6=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.GlobalIPv6Address}}{{end}}' "fscache-net-${label}")
  OWN_IP6=${OWN_IP6#invalid IP}
  if [ -z "$OWN_IP" ]; then
    echo "::error::${label}: could not determine netns own IP" >&2
    return 1
  fi
  docker run -d --name "fscache-tap-${label}" --net "container:fscache-net-${label}" \
    -v "$TRACE_OUT":/caps "$NETSHOOT" tcpdump -i any -n -U -w "/caps/${label}.pcap" >/dev/null
  wait_for_tcpdump "fscache-tap-${label}" "$label"
}

# SIGTERM makes tcpdump flush the pcap; `|| true` only tolerates a sidecar that has already stopped
freeze_capture() {
  docker stop -t 15 "fscache-tap-$1" >/dev/null 2>&1 || true
  sleep 1
}

teardown() {
  local label="$1"
  docker rm -f "fscache-cand-${label}" "fscache-tap-${label}" "fscache-net-${label}" >/dev/null 2>&1 || true
}

abort() { freeze_capture "$1"; teardown "$1"; }

# The candidate joins the monitored netns, with strace as its entrypoint so tracing starts before its first
# instruction and follows every thread (-ff).
start_candidate() {
  local label="$1" owner="fscache-net-$1" ok=0 t
  docker run --pull=never -d --name "fscache-cand-${label}" --net "container:${owner}" \
    -v "$TRACE_BIN":/trace:ro \
    -v "$TRACE_OUT":/out \
    -e FSCACHE_ANONYMOUS_LEVEL=readwrite \
    --entrypoint /trace/strace \
    "$REF" "${TRACE_FLAGS[@]}" -o "/out/${label}.strace" "$CANDIDATE_ENTRYPOINT" >/dev/null
  # the client runs inside the shared netns, so it reaches the server over loopback on either network
  for ((t = 1; t <= 30; t++)); do
    if docker exec "$owner" curl -sf "http://127.0.0.1:8080/healthz" >/dev/null 2>&1; then ok=1; break; fi
    sleep 1
  done
  if [ "$ok" != 1 ]; then
    echo "::error::${label}: candidate never became healthy over loopback" \
      "(egress policy may have changed its behavior)" >&2
    docker logs "fscache-cand-${label}" >&2 || true
    abort "$label"
    return 1
  fi
}

# real cache traffic over loopback inside the shared netns; status and bytes are asserted and kept in
# $SCRATCH/<label>.summary, so the two policies can be compared
load_traffic() {
  local label="$1" owner="fscache-net-$1"
  : > "$SCRATCH/${label}.summary"
  local i key payload put resp get body
  for ((i = 1; i <= 20; i++)); do
    key="k${i}"
    payload="fostercache-payload-${i}-abcdefgh"
    put=$(docker exec "$owner" curl -s -o /dev/null -w '%{http_code}' -X PUT --data-binary "$payload" \
      "http://127.0.0.1:8080/${key}")
    case "$put" in
      200|201) ;;
      *) echo "::error::${label}: PUT ${key} returned status ${put} (expected 200/201)" >&2
         abort "$label"; return 1;;
    esac
    resp=$(docker exec "$owner" curl -s -w $'\n%{http_code}' "http://127.0.0.1:8080/${key}")
    get=${resp##*$'\n'}
    body=${resp%$'\n'*}
    if [ "$get" != 200 ]; then
      echo "::error::${label}: GET ${key} returned status ${get} (expected 200)" >&2
      abort "$label"; return 1
    fi
    if [ "$body" != "$payload" ]; then
      echo "::error::${label}: GET ${key} returned wrong bytes (cache behavior differs)" >&2
      abort "$label"; return 1
    fi
    printf '%s PUT=%s GET=%s BYTES=%s\n' "$key" "$put" "$get" "${#body}" >> "$SCRATCH/${label}.summary"
  done
}

# The analyzer's verdict on the per-thread trace files of one label: its lines and its exit status
analyze_trace() {
  cat "$TRACE_OUT/$1".strace.* | python3 bin/analyze-egress-trace.py /dev/stdin "$OWN_IP" "$OWN_IP6"
}

# Both observers must be clean: the capture shows what was sent, the trace shows what was attempted, including
# what the kernel rejected before a packet left.
judge() {
  local label="$1"
  # stop the candidate so strace flushes and closes its trace files before they are read
  freeze_capture "$label"
  docker stop -t 15 "fscache-cand-${label}" >/dev/null 2>&1 || true
  sleep 1
  analyze_pcap "$label" "$OWN_IP" "$OWN_IP6"
  teardown "$label"
  echo "${label}: allowed_exact={127.0.0.1, ::1, ${OWN_IP} (self)${OWN_IP6:+, ${OWN_IP6} (self6)}}"
  if [ -s "$SCRATCH/${label}.flagged" ]; then
    echo "::error::${label}: candidate attempted name resolution (DNS) or an outbound connection to a non-allowed" \
      "address - seen on the wire" >&2
    cat "$SCRATCH/${label}.flagged" >&2
    return 1
  fi
  if ! analyze_trace "$label"; then
    echo "::error::${label}: the syscall trace shows a name-resolution or non-allowed outbound attempt" \
      "(forbidden even if the kernel rejected it before a packet), or is unusable - failing closed" >&2
    return 1
  fi
}

run_scenario() {
  local label="$1" net="$2"
  start_stack "$label" "$net"
  start_candidate "$label"
  load_traffic "$label"
  sleep 6   # idle: a phone-home timer may fire late
  judge "$label"
}

# The negative controls run on their own networks and pcaps, so they cannot contaminate the real measurement. Each
# makes the monitor see what it must catch; a monitor that does not is blind and no clean result can be trusted.
# `|| true` is only on the control traffic, never on the capture or the analysis. The addresses are RFC 5737
# documentation addresses.
control_a() {
  echo "-- control A: packet-emitting outbound (DNS / private-TCP / public-TCP / non-DNS UDP) --"
  start_stack ctlopen fscache-nc-open
  docker exec fscache-net-ctlopen sh -c 'dig +time=2 +tries=1 @203.0.113.53 probe.invalid >/dev/null 2>&1 || true'
  docker exec fscache-net-ctlopen sh -c 'nc -w 2 10.10.10.10 80 </dev/null >/dev/null 2>&1 || true'
  docker exec fscache-net-ctlopen sh -c 'nc -w 2 203.0.113.9 80 </dev/null >/dev/null 2>&1 || true'
  docker exec fscache-net-ctlopen sh -c 'printf audit-control | nc -u -w 1 203.0.113.1 4444 >/dev/null 2>&1 || true'
  sleep 2
  freeze_capture ctlopen
  analyze_pcap ctlopen "$OWN_IP" "$OWN_IP6"
  local flagged="$SCRATCH/ctlopen.flagged"
  echo "control A flagged flows:"; cat "$flagged"
  grep -q '^DNS ' "$flagged" || fail "control A: startup DNS lookup NOT observed - monitor blind to name resolution"
  grep -qxF "UDP ${OWN_IP} > 203.0.113.1:4444" "$flagged" ||
    fail "control A: non-DNS UDP to 203.0.113.1:4444 NOT flagged (the audited false negative is not fixed)"
  grep -qxF "TCP ${OWN_IP} > 10.10.10.10:80" "$flagged" || fail "control A: private-TCP connect NOT flagged"
  grep -qxF "TCP ${OWN_IP} > 203.0.113.9:80" "$flagged" || fail "control A: public-TCP connect NOT flagged"
  teardown ctlopen
}

# A connect on the --internal network is denied before any packet leaves: the capture is blind to it, and only the
# syscall trace, taken by the candidate's tracer and judged by its analyzer, sees the attempt.
control_b() {
  echo "-- control B: denied-before-packet connect (syscall attribution) --"
  start_stack ctldenied fscache-nc-denied
  # a loopback ping, so the capture is provably live
  docker exec fscache-net-ctldenied sh -c 'ping -c 1 -W 2 127.0.0.1 >/dev/null 2>&1 || true'
  docker run --rm --net "container:fscache-net-ctldenied" -v "$TRACE_BIN":/trace:ro -v "$TRACE_OUT":/out \
    --entrypoint /trace/strace "$NETSHOOT" "${TRACE_FLAGS[@]}" -o /out/ctldenied.strace nc -w 2 203.0.113.7 80 \
    >/dev/null 2>&1 || true
  sleep 1
  freeze_capture ctldenied
  analyze_pcap ctldenied "$OWN_IP" "$OWN_IP6"
  if grep -qF '203.0.113.7' "$SCRATCH/ctldenied.packets"; then
    fail "control B: a packet for 203.0.113.7 WAS emitted - this control is not demonstrating a packetless denial"
  fi
  local verdict
  verdict=$(analyze_trace ctldenied || true)
  grep -qxF 'OUT connect 203.0.113.7:80' <<< "$verdict" ||
    fail "control B: the analyzer did NOT report the denied-before-packet connect attempt"
  echo "control B: the capture is blind; the analyzer reports: ${verdict}"
  teardown ctldenied
}

docker network create fscache-open >/dev/null 2>&1 || true
docker network create --internal fscache-denied >/dev/null 2>&1 || true
docker network create fscache-nc-open >/dev/null 2>&1 || true
docker network create --internal fscache-nc-denied >/dev/null 2>&1 || true
for n in fscache-denied fscache-nc-denied; do
  [ "$(docker network inspect -f '{{.Internal}}' "$n")" = true ] \
    || fail "network $n is not --internal: the denied phase would run with egress open"
done

echo "== phase pre-0: build and prove the static candidate tracer =="
get_static_strace

echo "== phase 0: negative controls (prove the monitor detects every branch) =="
control_a
control_b

echo "== phase 1: ordinary network =="
run_scenario open fscache-open

echo "== phase 2: egress-denied (--internal) network =="
run_scenario denied fscache-denied

echo "== phase 3: identical cache behavior across policies (status + bytes) =="
if ! diff -u "$SCRATCH/open.summary" "$SCRATCH/denied.summary"; then
  echo "::error::service behaved differently under egress-denied vs ordinary network (status/bytes mismatch)" >&2
  exit 1
fi

echo "REQ-PRIV-001-AC1: the candidate was syscall-traced from its first instruction and packet-captured in both" \
  "policies: no DNS and no non-allowed outbound, sent or merely attempted, at startup, under load or idle; identical" \
  "status codes and bytes across policies. The capture was proven to catch DNS, non-DNS UDP and TCP SYN, and the" \
  "trace analyzer the packetless connect(203.0.113.7:80)."

echo 'results=[{"ac":"REQ-PRIV-001-AC1","result":"pass"}]' >> "$GITHUB_OUTPUT"
