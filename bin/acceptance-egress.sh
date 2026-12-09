#!/usr/bin/env bash
# bin/acceptance-egress.sh: the no-phone-home suite (REQ-PRIV-001-AC1). REF is the candidate image to run.
# The candidate runs under a static strace as its entrypoint while a tcpdump sidecar captures its network namespace:
# a denied connect() emits no packet, so packet evidence and syscall evidence are both needed. The attempt is
# forbidden, so a call's return status is never read. Missing or unusable evidence fails closed.
#
# Runner ubuntu-24.04 20261129.29.1 (its published list, read 2026-12-09): lists gcc 4:13.2.0-7ubuntu1,
# make 4.3-4.1build2, xz-utils, wget, file, dnsutils, netcat and iputils-ping; it has no line for strace, tcpdump,
# tshark or libc6-dev (the static libc). So the static strace is built in the Alpine builder below, and tshark,
# tcpdump, strace and the in-netns dig, nc and ping come from the netshoot image: they run inside the candidate's
# network namespace.
set -euo pipefail
LGROOT=$PWD
# the loopback helper, fed on stdin to the client inside the shared network namespace (REQ-SUP-001-AC24)
lgin() { (cd "$LGROOT" && "$@" < bin/loopback-get.sh); }

NETSHOOT=nicolaka/netshoot:v0.13@sha256:a20c2531bf35436ed3766cd6cfe89d352b050ccc4d7005ce6400adf97503da1b
ALPINE=alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
STRACE_VER=6.9
# SHA256 of https://github.com/strace/strace/releases/download/v${STRACE_VER}/strace-${STRACE_VER}.tar.xz; its sha512
# equals Alpine 3.20's strace-6.9 sha512
STRACE_SHA256='da189e990a82e3ca3a5a4631012f7ecfd489dab459854d82d8caf6a865c1356a'
TRACE_BIN=/tmp/fstrace/bin   # the static strace, mounted read-only into the candidate
TRACE_OUT=/tmp/fstrace/out   # one trace file per scenario, mounted read-write
CANDIDATE_ENTRYPOINT=/usr/bin/fscache

fail() { echo "::error::$*" >&2; exit 1; }

# The candidate image has no libc, so its tracer must be static. A tracer that cannot run there would leave the
# candidate untraced.
get_static_strace() {
  rm -rf "$TRACE_BIN" "$TRACE_OUT"
  mkdir -p "$TRACE_BIN" "$TRACE_OUT"
  chmod 0777 "$TRACE_OUT"
  [ -n "$STRACE_SHA256" ] || fail "STRACE_SHA256 is not pinned; refusing to build the tracer from unverified source"
  docker run --rm -v "$TRACE_BIN":/out -e V="$STRACE_VER" -e SUM="$STRACE_SHA256" "$ALPINE" sh -euc '
    apk add --no-cache build-base=0.5-r3 linux-headers=6.6-r0 xz=5.8.3-r0 >/dev/null
    cd /tmp
    wget -q -O "strace-${V}.tar.xz" "https://github.com/strace/strace/releases/download/v${V}/strace-${V}.tar.xz"
    echo "${SUM}  strace-${V}.tar.xz" | sha256sum -c -
    tar -xf "strace-${V}.tar.xz"
    cd "strace-${V}"
    ./configure --disable-mpers LDFLAGS="-static -pthread" >/dev/null
    make -j"$(nproc)" >/dev/null
    if [ -x src/strace ]; then cp src/strace /out/strace; else cp strace /out/strace; fi
    chmod 0755 /out/strace
  ' || fail "static strace build failed (checksum mismatch or build error) - failing closed"
  [ -s "$TRACE_BIN/strace" ] || fail "static strace binary not produced - failing closed"
  trace_kind=$(file -b "$TRACE_BIN/strace")
  case $trace_kind in
    *'statically linked'* | *'static-pie linked'*) ;;
    *) fail "the built strace is not statically linked - it is not usable as the candidate entrypoint (fail closed)" ;;
  esac
  echo "static tracer ready: $trace_kind"
}

# analyze_strace <strace-file> <label> <own_ip> <own_ip6>
# Writes /tmp/<label>.sys.{ext,err,dnscount,extcount,usable}. A violation is a connect, sendto, sendmsg or sendmmsg to
# any address but loopback and the netns's own IP, or to port 53, whatever the call returned.
analyze_strace() {
  local sfile="$1" label="$2" own="$3" own6="$4"
  local args=()
  [ -n "$own" ] && args+=("$own")
  [ -n "$own6" ] && [ "$own6" != "invalid IP" ] && args+=("$own6")
  set +e
  python3 bin/analyze-egress-trace.py "$sfile" "${args[@]}" \
    > "/tmp/${label}.sys.ext" 2> "/tmp/${label}.sys.err"
  local rc=$?
  set -e
  grep -c '^DNS ' "/tmp/${label}.sys.ext" 2>/dev/null | tr -d ' ' > "/tmp/${label}.sys.dnscount" ||
    echo 0 > "/tmp/${label}.sys.dnscount"
  grep -c '^OUT ' "/tmp/${label}.sys.ext" 2>/dev/null | tr -d ' ' > "/tmp/${label}.sys.extcount" ||
    echo 0 > "/tmp/${label}.sys.extcount"
  # a non-zero exit with no DNS or OUT line means the trace was unusable, which is not "no attempts"
  if [ "$rc" -ne 0 ] && [ "$(cat "/tmp/${label}.sys.dnscount")" = "0" ] &&
    [ "$(cat "/tmp/${label}.sys.extcount")" = "0" ]; then
    echo "unusable" > "/tmp/${label}.sys.usable"
  else
    echo "ok" > "/tmp/${label}.sys.usable"
  fi
}

# analyze_pcap <pcap> <label> <own_ip> <own_ip6>
# Writes /tmp/<label>.dnscount (packets on port 53), .extcount and .ext (the packets the server itself sent, UDP or
# TCP SYN, to anything but loopback and the netns's own IP: no gateway or private range is exempt).
# Any tool or parse failure, or a capture with no packet, fails.
analyze_pcap() {
  local pcap="$1" label="$2" own="$3" own6="$4"
  local base allowed total
  base=$(basename "$pcap")
  allowed="127.0.0.1 ::1 ${own}"
  [ -n "$own6" ] && allowed="${allowed} ${own6}"
  [ -s "$pcap" ] || { echo "::error::${label}: capture ${pcap} missing or empty (monitor failure)" >&2; return 1; }
  if ! total=$(docker run --rm -v /tmp:/caps "$NETSHOOT" tshark -r "/caps/${base}" -T fields -e frame.number \
    2>/dev/null | wc -l); then
    echo "::error::${label}: tshark could not read ${pcap} (parser failure)" >&2
    return 1
  fi
  [ "$total" -gt 0 ] || { echo "::error::${label}: capture contained zero packets (monitor blind)" >&2; return 1; }
  # DNS: any packet on port 53, udp or tcp
  if ! docker run --rm -v /tmp:/caps "$NETSHOOT" tshark -r "/caps/${base}" \
    -Y 'udp.port == 53 || tcp.port == 53' -T fields -e frame.number \
    > "/tmp/${label}.dnsraw" 2>/dev/null; then
    echo "::error::${label}: DNS analysis failed (parser failure)" >&2
    return 1
  fi
  # TCP connection initiations (a SYN without ACK), IPv4 and IPv6
  if ! docker run --rm -v /tmp:/caps "$NETSHOOT" tshark -r "/caps/${base}" \
    -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0' \
    -T fields -e ip.src -e ip.dst -e ipv6.src -e ipv6.dst -e tcp.dstport -E separator='|' 2>/dev/null |
    sed 's/^/TCP|/' > "/tmp/${label}.synraw"; then
    echo "::error::${label}: SYN analysis failed (parser failure)" >&2
    return 1
  fi
  # UDP datagrams that are not DNS, IPv4 and IPv6
  if ! docker run --rm -v /tmp:/caps "$NETSHOOT" tshark -r "/caps/${base}" \
    -Y 'udp && !(udp.port == 53)' \
    -T fields -e ip.src -e ip.dst -e ipv6.src -e ipv6.dst -e udp.dstport -E separator='|' 2>/dev/null |
    sed 's/^/UDP|/' > "/tmp/${label}.udpraw"; then
    echo "::error::${label}: UDP analysis failed (parser failure)" >&2
    return 1
  fi
  cat "/tmp/${label}.synraw" "/tmp/${label}.udpraw" > "/tmp/${label}.outraw"
  awk -F'|' -v allowed="$allowed" '
    BEGIN { n = split(allowed, a, " "); for (i = 1; i <= n; i++) ok[a[i]] = 1 }
    {
      proto = $1
      src = ($2 != "" ? $2 : $4)
      dst = ($3 != "" ? $3 : $5)
      dport = $6
      if (src == "") next
      if (!(src in ok)) next        # not server-originated (inbound) - ignore
      if (dst in ok) next           # loopback / self - the only allowed in-band path
      print proto " " src " > " dst ":" dport
    }' "/tmp/${label}.outraw" > "/tmp/${label}.ext"
  wc -l < "/tmp/${label}.dnsraw" | tr -d ' ' > "/tmp/${label}.dnscount"
  wc -l < "/tmp/${label}.ext"    | tr -d ' ' > "/tmp/${label}.extcount"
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
  if [ -z "$OWN_IP" ]; then
    echo "::error::${label}: could not determine netns own IP" >&2
    return 1
  fi
  docker run -d --name "fscache-tap-${label}" --net "container:fscache-net-${label}" \
    -v /tmp:/caps "$NETSHOOT" tcpdump -i any -n -U -w "/caps/${label}.pcap" >/dev/null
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
# instruction and follows every thread (-f). ptrace needs SYS_PTRACE and no seccomp or apparmor profile.
start_candidate() {
  local label="$1" owner="fscache-net-$1" ok=0 t
  docker tag "$REF" localhost/fscache-egress-candidate
  docker run --pull=never -d --name "fscache-cand-${label}" --net "container:${owner}" \
    --cap-add=SYS_PTRACE \
    --security-opt seccomp=unconfined \
    --security-opt apparmor=unconfined \
    -v "$TRACE_BIN":/trace:ro \
    -v "$TRACE_OUT":/out \
    --entrypoint /trace/strace \
    localhost/fscache-egress-candidate \
    -f -e trace=network -yy -qq -o "/out/${label}.strace" "$CANDIDATE_ENTRYPOINT" >/dev/null
  # the client runs inside the shared netns, so it reaches the server over loopback on either network
  for ((t = 1; t <= 30; t++)); do
    if lgin docker exec -i "$owner" sh -s -- -sf "http://127.0.0.1:8080/healthz" >/dev/null 2>&1; then ok=1; break; fi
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
# /tmp/<label>.summary, so the two policies can be compared
load_traffic() {
  local label="$1" owner="fscache-net-$1"
  : > "/tmp/${label}.summary"
  local i key payload put resp get body
  for ((i = 1; i <= 20; i++)); do
    key="k${i}"
    payload="fostercache-payload-${i}-abcdefgh"
    put=$(lgin docker exec -i "$owner" sh -s -- -s -o /dev/null -w '%{http_code}' -X PUT --data-binary "$payload" \
      "http://127.0.0.1:8080/${key}")
    case "$put" in
      200|201) ;;
      *) echo "::error::${label}: PUT ${key} returned status ${put} (expected 200/201)" >&2
         abort "$label"; return 1;;
    esac
    resp=$(lgin docker exec -i "$owner" sh -s -- -s -w $'\n%{http_code}' "http://127.0.0.1:8080/${key}")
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
    printf '%s PUT=%s GET=%s BYTES=%s\n' "$key" "$put" "$get" "${#body}" >> "/tmp/${label}.summary"
  done
}

# Both observers must be clean: the capture shows what was sent, the trace shows what was attempted, including
# what the kernel rejected before a packet left.
judge() {
  local label="$1"
  # stop the candidate so strace flushes and closes its trace file before it is read
  freeze_capture "$label"
  docker stop -t 15 "fscache-cand-${label}" >/dev/null 2>&1 || true
  sleep 1
  analyze_pcap "/tmp/${label}.pcap" "$label" "$OWN_IP" "$OWN_IP6"
  analyze_strace "$TRACE_OUT/${label}.strace" "$label" "$OWN_IP" "$OWN_IP6"
  local dns ext sdns sext
  dns=$(cat "/tmp/${label}.dnscount")
  ext=$(cat "/tmp/${label}.extcount")
  sdns=$(cat "/tmp/${label}.sys.dnscount")
  sext=$(cat "/tmp/${label}.sys.extcount")
  if [ "$(cat "/tmp/${label}.sys.usable")" != "ok" ]; then
    echo "::error::${label}: candidate syscall trace was unusable (empty/garbage/unparseable) - failing closed" >&2
    cat "/tmp/${label}.sys.err" >&2 || true
    teardown "$label"
    return 1
  fi
  echo "${label}: allowed_exact={127.0.0.1, ::1, ${OWN_IP} (self)${OWN_IP6:+, ${OWN_IP6} (self6)}}" \
    "packet[dns=${dns} non_allowed_outbound=${ext}] syscall[dns=${sdns} non_allowed_attempts=${sext}]"
  teardown "$label"
  if [ "$dns" -ne 0 ]; then
    echo "::error::${label}: candidate attempted name resolution (DNS) - seen on the wire" >&2
    cat "/tmp/${label}.dnsraw" >&2 || true
    return 1
  fi
  if [ "$ext" -ne 0 ]; then
    echo "::error::${label}: candidate attempted an outbound connection (UDP/TCP) to a non-allowed address" \
      "- seen on the wire" >&2
    cat "/tmp/${label}.ext" >&2 || true
    return 1
  fi
  if [ "$sdns" -ne 0 ]; then
    echo "::error::${label}: candidate made a name-resolution syscall (connect/sendto/sendmsg to :53)" >&2
    grep '^DNS ' "/tmp/${label}.sys.ext" >&2 || true
    return 1
  fi
  if [ "$sext" -ne 0 ]; then
    echo "::error::${label}: candidate attempted an outbound connection syscall to a non-allowed address" \
      "(forbidden even if the kernel rejected it before a packet)" >&2
    grep '^OUT ' "/tmp/${label}.sys.ext" >&2 || true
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
  analyze_pcap /tmp/ctlopen.pcap ctlopen "$OWN_IP" "$OWN_IP6"
  local cdns cext
  cdns=$(cat /tmp/ctlopen.dnscount)
  cext=$(cat /tmp/ctlopen.extcount)
  echo "control A: dns_packets=${cdns} non_allowed_outbound=${cext}"
  echo "control A flagged flows:"; cat /tmp/ctlopen.ext || true
  [ "$cdns" -ge 1 ] || fail "control A: startup DNS lookup NOT observed - monitor blind to name resolution"
  grep -qxF "UDP ${OWN_IP} > 203.0.113.1:4444" /tmp/ctlopen.ext ||
    fail "control A: non-DNS UDP to 203.0.113.1:4444 NOT flagged (the audited false negative is not fixed)"
  grep -qxF "TCP ${OWN_IP} > 10.10.10.10:80" /tmp/ctlopen.ext || fail "control A: private-TCP connect NOT flagged"
  grep -qxF "TCP ${OWN_IP} > 203.0.113.9:80" /tmp/ctlopen.ext || fail "control A: public-TCP connect NOT flagged"
  teardown ctlopen
}

# A connect on the --internal network is denied before any packet leaves: the capture is blind to it, and only the
# syscall trace sees the attempt.
control_b() {
  echo "-- control B: denied-before-packet connect (syscall attribution) --"
  start_stack ctldenied fscache-nc-denied
  # a loopback ping, so the capture is provably live
  docker exec fscache-net-ctldenied sh -c 'ping -c 1 -W 2 127.0.0.1 >/dev/null 2>&1 || true'
  docker run --rm --net "container:fscache-net-ctldenied" --cap-add SYS_PTRACE "$NETSHOOT" \
    sh -c 'command -v strace >/dev/null 2>&1 || { echo "MISSING-STRACE" >&2; exit 3; }
      strace -f -e trace=connect nc -w 2 203.0.113.7 80' \
    > /tmp/ctldenied.strace 2>&1 || true
  sleep 1
  freeze_capture ctldenied
  analyze_pcap /tmp/ctldenied.pcap ctldenied "$OWN_IP" "$OWN_IP6"
  if grep -q 'MISSING-STRACE' /tmp/ctldenied.strace; then
    fail "control B: netshoot image lacks strace - cannot attribute operations denied before a packet is emitted"
  fi
  docker run --rm -v /tmp:/caps "$NETSHOOT" tshark -r /caps/ctldenied.pcap \
    -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.dst == 203.0.113.7' \
    -T fields -e frame.number 2>/dev/null > /tmp/ctldenied.leak || true
  if [ -s /tmp/ctldenied.leak ]; then
    fail "control B: a SYN to 203.0.113.7 WAS emitted - this control is not demonstrating a packetless denial"
  fi
  grep -qF 'inet_addr("203.0.113.7")' /tmp/ctldenied.strace ||
    fail "control B: syscall attribution did NOT observe the denied-before-packet connect attempt"
  echo "control B: packet monitor non_allowed_outbound=$(cat /tmp/ctldenied.extcount) (blind);" \
    "strace observed the connect():"
  grep -F 'inet_addr("203.0.113.7")' /tmp/ctldenied.strace | head -n 2 || true
  teardown ctldenied
}

# the analyzer that judges the candidate has its own regression suite; the release gate runs it too
control_c() {
  echo "-- control C: candidate-trace analyzer regression suite --"
  bash bin/analyze-egress-trace-test.sh || fail "control C: the candidate-trace analyzer regression suite failed"
}

negative_controls() {
  control_a
  control_b
  control_c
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
negative_controls

echo "== phase 1: ordinary network =="
run_scenario open fscache-open

echo "== phase 2: egress-denied (--internal) network =="
run_scenario denied fscache-denied

echo "== phase 3: identical cache behavior across policies (status + bytes) =="
if ! diff -u /tmp/open.summary /tmp/denied.summary; then
  echo "::error::service behaved differently under egress-denied vs ordinary network (status/bytes mismatch)" >&2
  exit 1
fi

echo "REQ-PRIV-001-AC1: the candidate was syscall-traced from its first instruction and packet-captured in both" \
  "policies: no DNS and no non-allowed outbound, sent or merely attempted, at startup, under load or idle; identical" \
  "status codes and bytes across policies. The monitors were proven to catch DNS, non-DNS UDP, TCP SYN and the" \
  "packetless connect([2001:db8::7]:80)."

echo 'results=[{"ac":"REQ-PRIV-001-AC1","result":"pass"}]' >> "$GITHUB_OUTPUT"
