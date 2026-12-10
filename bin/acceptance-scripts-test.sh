#!/usr/bin/env bash
# Behaviour of the acceptance suite scripts (bin/acceptance-*.sh): the egress controls and counting, the
# results lines of the maven scripts, and the gradle cold-key step. Functions are read from the committed scripts,
# never copied here; docker, curl and python3 are fakes on a PATH folder, so nothing real runs.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
egress="$here/acceptance-egress.sh"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
fake="$work/fake"; T="$work/t"; mkdir -p "$fake" "$T"
pass=0; fail=0
ok() { echo "PASS: $1"; pass=$((pass+1)); }
bad() { echo "FAIL: $1"; fail=$((fail+1)); }
# extract FILE NAME OPENING-LINE CLOSING-LINE: the function from its opening line to its closing line, with /tmp/ pointed at $T/
extract() { awk -v o="$3" -v c="$4" '$0 == o {on=1} on {print} on && $0 == c {exit}' "$1" | sed "s#/tmp/#$T/#g"; }
control_b=$(extract "$egress" control_b 'control_b() {' '}')
start_candidate=$(extract "$egress" start_candidate 'start_candidate() {' '}')
analyze_strace=$(extract "$egress" analyze_strace 'analyze_strace() {' '}')
for f in control_b start_candidate analyze_strace; do
  [ -n "${!f}" ] || { echo "FAIL: $f not found in acceptance-egress.sh"; exit 1; }
done

# ---- A: the final pass line names the address control B tested
final=$(awk '/^echo "REQ-PRIV-001-AC1/ {on=1} on {print} on && /results=/ {exit}' "$egress")
if grep -qF '203.0.113.7:80' <<<"$final" && ! grep -qF '2001:db8::7' <<<"$final"; then
  ok "A the REQ-PRIV-001-AC1 line names 203.0.113.7:80 and not 2001:db8::7"
else bad "A the REQ-PRIV-001-AC1 line names 203.0.113.7:80 and not 2001:db8::7"; fi

# ---- B and C: control_b
cat > "$fake/docker" <<'EOD'
#!/usr/bin/env bash
case "$*" in
  *tshark*)
    case "${FAKE_TSHARK:-empty}" in fail) exit 1 ;; frame) echo 7 ;; esac
    exit 0 ;;
  *strace*)
    case "${FAKE_STRACE:-with}" in
      with) echo 'connect(3, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("203.0.113.7")}, 16) = -1 ENETUNREACH' ;;
      missing) echo MISSING-STRACE >&2; exit 3 ;;
      empty) : ;;
    esac
    exit 0 ;;
  *) exit 0 ;;
esac
EOD
chmod +x "$fake/docker"
run_b() { # TSHARK-mode STRACE-mode -> rc, out
  echo 0 > "$T/ctldenied.extcount"; rm -f "$T/ctldenied.strace" "$T/ctldenied.leak"
  out=$( (
    set -euo pipefail
    PATH="$fake:$PATH"; export FAKE_TSHARK="$1" FAKE_STRACE="$2"
    NETSHOOT=netshoot OWN_IP=10.0.0.2 OWN_IP6=""
    start_stack() { :; }; freeze_capture() { :; }; analyze_pcap() { :; }; teardown() { :; }
    fail() { echo "::error::$*" >&2; exit 1; }
    eval "$control_b"
    control_b
  ) 2>&1 ); rc=$?
}
run_b empty with
if [ "$rc" -eq 0 ] && grep -qF 'strace observed the connect()' <<<"$out"; then
  ok "B1 a SYN query that runs and prints nothing is the proof: control B succeeds"
else bad "B1 a SYN query that runs and prints nothing is the proof (rc=$rc): ${out:0:200}"; fi
run_b fail with
if [ "$rc" -ne 0 ] && ! grep -qF 'strace observed the connect()' <<<"$out"; then
  ok "B2 a SYN query that fails to run stops control B"
else bad "B2 a SYN query that fails to run stops control B (rc=$rc): ${out:0:200}"; fi
run_b frame with
if [ "$rc" -ne 0 ] && grep -qF 'SYN to 203.0.113.7 WAS emitted' <<<"$out"; then
  ok "B3 a SYN query that prints a frame number fails naming the emitted SYN"
else bad "B3 a SYN query that prints a frame number fails naming the emitted SYN (rc=$rc): ${out:0:200}"; fi
run_b empty empty
if [ "$rc" -ne 0 ] && ! grep -qF 'strace observed the connect()' <<<"$out" &&
  grep -qE 'did NOT observe the denied-before-packet connect attempt|lacks strace' <<<"$out"; then
  ok "C2a a strace run that prints no connect line fails control B"
else bad "C2a a strace run that prints no connect line fails control B (rc=$rc): ${out:0:200}"; fi
run_b empty missing
if [ "$rc" -ne 0 ] && ! grep -qF 'strace observed the connect()' <<<"$out" && grep -qF MISSING-STRACE "$T/ctldenied.strace"; then
  ok "C2b a netshoot image without strace fails control B, its output kept in ctldenied.strace"
else bad "C2b a netshoot image without strace fails control B (rc=$rc): ${out:0:200}"; fi
run_b empty with
if grep -qF 'inet_addr("203.0.113.7")' "$T/ctldenied.strace" 2>/dev/null; then
  ok "C2c the strace run's output goes to ctldenied.strace"
else bad "C2c the strace run's output goes to ctldenied.strace"; fi

# ---- C1: a tracer that is not static leaves the candidate unhealthy
cat > "$fake/docker-dead" <<'EOD'
#!/usr/bin/env bash
[ "$1" != exec ] || exit 1
exit 0
EOD
cat > "$fake/docker-alive" <<'EOD'
#!/usr/bin/env bash
exit 0
EOD
chmod +x "$fake/docker-dead" "$fake/docker-alive"
run_c() { # fake docker name -> rc, out
  mkdir -p "$work/c1"; cp "$fake/$1" "$work/c1/docker"
  out=$( (
    set -euo pipefail
    PATH="$work/c1:$PATH"
    REF=img TRACE_BIN="$T/bin" TRACE_OUT="$T/out" CANDIDATE_ENTRYPOINT=/usr/bin/fscache LGROOT="$work"
    abort() { :; }; sleep() { :; }; lgin() { "$@" < /dev/null; }
    eval "$start_candidate"
    start_candidate lbl
  ) 2>&1 ); rc=$?
}
run_c docker-dead
if [ "$rc" -ne 0 ] && grep -qF 'candidate never became healthy over loopback' <<<"$out"; then
  ok "C1 a candidate that never answers over loopback fails the start"
else bad "C1 a candidate that never answers over loopback fails the start (rc=$rc): ${out:0:200}"; fi
run_c docker-alive
if [ "$rc" -eq 0 ]; then ok "C1b a candidate that answers starts"; else bad "C1b a candidate that answers starts (rc=$rc): ${out:0:200}"; fi

# ---- G: analyze_strace counts
cat > "$fake/python3" <<'EOD'
#!/usr/bin/env bash
[ -z "${FAKE_PY_LINES:-}" ] || printf '%b' "$FAKE_PY_LINES"
exit "${FAKE_PY_RC:-0}"
EOD
chmod +x "$fake/python3"
count_case() { # name, lines, rc, want dns, want ext, want usable
  rm -f "$T"/g.sys.*
  ( set -euo pipefail; PATH="$fake:$PATH"; export FAKE_PY_LINES="$2" FAKE_PY_RC="$3"
    eval "$analyze_strace"; analyze_strace "$T/in.strace" g 10.0.0.2 "" ) > /dev/null 2>&1
  local got; got="$(cat "$T/g.sys.dnscount" 2>/dev/null)/$(cat "$T/g.sys.extcount" 2>/dev/null)/$(cat "$T/g.sys.usable" 2>/dev/null)"
  if [ "$got" = "$4/$5/$6" ]; then ok "G $1"; else bad "G $1 (got $got, wanted $4/$5/$6)"; fi
}
count_case "no analyzer output and exit 0 counts 0 and 0, usable ok" "" 0 0 0 ok
count_case "2 DNS lines and 1 OUT line count 2 and 1, usable ok" 'DNS a\nDNS b\nOUT c\n' 1 2 1 ok
count_case "a non-zero exit with no lines is unusable" "" 2 0 0 unusable
count_case "lines that only contain the words are not counted" 'x DNS a\nOUTX\n' 0 0 0 ok

# ---- E (static): which maven script writes which results
code() { grep -v '^[[:space:]]*#' "$1"; }
if code "$here/acceptance-maven.sh" | grep -qF 'REQ-MAVEN-001-AC1' && code "$here/acceptance-maven.sh" | grep -qF 'REQ-MAVEN-001-AC2' &&
  code "$here/acceptance-maven.sh" | grep -qF 'GITHUB_OUTPUT' && ! code "$here/acceptance-maven.sh" | grep -qF 'REQ-EVICT-002-AC4'; then
  ok "E acceptance-maven.sh writes the REQ-MAVEN-001-AC1 and AC2 results"
else bad "E acceptance-maven.sh writes the REQ-MAVEN-001-AC1 and AC2 results"; fi
if ! code "$here/acceptance-maven-capped.sh" | grep -qE 'REQ-MAVEN-001-AC[12]' &&
  code "$here/acceptance-maven-capped.sh" | grep -qF '"ac":"REQ-EVICT-002-AC4"'; then
  ok "E acceptance-maven-capped.sh writes only the REQ-EVICT-002-AC4 result"
else bad "E acceptance-maven-capped.sh writes only the REQ-EVICT-002-AC4 result"; fi

# ---- F: the cold-key step of acceptance-gradle.sh
cat > "$fake/curl" <<'EOD'
#!/usr/bin/env bash
case "$*" in *-w*) printf 200 ;; esac
exit 0
EOD
chmod +x "$fake/curl"
cwd="$work/gcwd"; mkdir -p "$cwd/bench/gradle-sample"; printf ':core:compileJava\n:app:jar\n' > "$cwd/bench/gradle-sample/expected-from-cache.txt"
cold_case() { # function name, log content, label -> rc, so, se
  local step; step=$(extract "$here/acceptance-gradle.sh" "$1" "$1() (" ')')
  if [ -z "$step" ]; then rc=127; so=""; se="$1 not found"; return; fi
  printf '%s' "$2" > "$T/cold.log"; rm -f "$T/task-keys.txt" "$T/metrics-cold.txt"
  se=$( cd "$cwd" && PATH="$fake:$PATH" bash -c 'set -eo pipefail; eval "$1"; '"$1" _ "$step" 2>&1 >"$work/so" ); rc=$?
  so=$(cat "$work/so")
}
for fn in check_cold_keys step_07; do
  cold_case "$fn" "other line
Build cache key for task ':app:jar' is bbb
" x
  if [ "$rc" -ne 0 ] && grep -qF 'no cache key logged for expected task :core:compileJava' <<<"$se"; then
    ok "F $fn without a logged key for the first task fails naming the task on stderr"
  elif [ "$fn" = check_cold_keys ] || [ "$rc" != 127 ]; then
    bad "F $fn without a logged key for the first task fails naming the task on stderr (rc=$rc): ${se:0:160}"
  fi
  cold_case "$fn" "Build cache key for task ':core:compileJava' is aaa
Build cache key for task ':app:jar' is bbb
" x
  if [ "$rc" -eq 0 ] && grep -qxF 'stored: :core:compileJava -> aaa' <<<"$so" && grep -qxF 'stored: :app:jar -> bbb' <<<"$so"; then
    ok "F $fn with every key logged prints stored: <task> -> <key> for each"
  elif [ "$fn" = check_cold_keys ] || [ "$rc" != 127 ]; then
    bad "F $fn with every key logged prints stored lines (rc=$rc): ${so:0:160} ${se:0:160}"
  fi
done

echo "acceptance-scripts: $pass passed, $fail failed"; [ "$fail" -eq 0 ]
