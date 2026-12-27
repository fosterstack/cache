#!/usr/bin/env bash
# proves: REQ-TLS-002-AC7
# bin/acceptance-serve.sh (the `gradle pq` case) and bin/acceptance-gradle-pq.sh with stand-ins in scratch trees: a fake
# docker and openssl that log their arguments, a fake JAVA_HOME with keytool and java, a fake gradlew.
# The only real socket is a loopback listener (netcat) on 18097, standing for the post-quantum server's port.
set -euo pipefail
root=${ACC_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
work=$(mktemp -d -t cache5-pqtest.XXXXXX)
listener=""
trap '[ -z "$listener" ] || kill "$listener" 2>/dev/null || true; [ -d "$work" ] && rm -rf -- "$work"' EXIT
fails=0
CASE=""
check() {
  local description=$1
  shift
  if "$@"; then echo "ok: $description"; return; fi
  echo "FAIL: $description"
  fails=$((fails + 1))
  [ ! -f "$CASE/err" ] || tail -n 3 "$CASE/err"
}
not() { ! "$@"; }
ID=sha256:$(printf 'b%.0s' $(seq 1 64))
mkdir -p "$work/hostbin"

cat >"$work/hostbin/docker" <<'SH'
#!/usr/bin/env bash
echo "docker $*" >>"$CASE/docker.log"
[ "$1" != image ] || echo "$FAKE_ID"
exit 0
SH
cat >"$work/hostbin/openssl" <<'SH'
#!/usr/bin/env bash
echo "openssl $*" >>"$CASE/openssl.log"
alert() {
  printf '40A7753E5E7C0000:error:%s:SSL routines:ssl3_read_bytes:%s:' "$1" "$2"
  printf '../ssl/record/rec_layer_s3.c:1599:SSL alert number %s\n' "$3"
}
refused_connection() {
  echo "40A7753E5E7C0000:error:8000006F:system library:BIO_connect:Connection refused:calling connect()"
  echo "40A7753E5E7C0000:error:10000067:BIO routines:BIO_connect:connect error:../crypto/bio/bio_sock2.c:116:"
  echo "connect:errno=111"
}
case "${1:-}" in
  s_client)
    case "${S_CLIENT:-refused}" in
      refused) alert 0A000410 'sslv3 alert handshake failure' 40 >&2; exit "${S_CLIENT_RC:-1}" ;;
      refused32) alert 0A000410 'ssl/tls alert handshake failure' 40 >&2; exit 1 ;;
      noserver) refused_connection >&2; exit 1 ;;
      otheralert) alert 0A00042E 'tlsv1 alert protocol version' 70 >&2; exit 1 ;;
      silent) exit 1 ;;
      *) echo "CONNECTION ESTABLISHED"; echo "Protocol version: TLSv1.3"; exit "${S_CLIENT_RC:-0}" ;;
    esac ;;
esac
prev=""
for word in "$@"; do
  case "$prev" in -out|-keyout) printf 'fake-%s\n' "$prev" >"$word"; chmod 600 "$word" ;; esac
  prev=$word
done
exit 0
SH
chmod +x "$work/hostbin/"*

serve() {
  local name=$1 action=$2
  shift 2
  export CASE="$work/$name" FAKE_ID=$ID
  local tree="$CASE/tree"
  mkdir -p "$tree/bin" "$CASE/tls"
  : >"$CASE/docker.log"
  : >"$CASE/openssl.log"
  cp "$root/bin/acceptance-serve.sh" "$root/bin/acceptance-err-trap.sh" "$tree/bin/"
  RC=0
  (cd "$tree" && env IMAGE_REF=$ID "$@" PATH="$work/hostbin:$PATH" bash bin/acceptance-serve.sh gradle "$action" \
    >"$CASE/out" 2>"$CASE/err" </dev/null) || RC=$?
}
passed() { [ "$RC" = 0 ]; }
exited() { [ "$RC" = "$1" ]; }
contains() { [[ "$1" == *"$2"* ]]; }
ends_with() { [[ "$1" == *"$2" ]]; }
logged() { grep -q -- "$2" "$CASE/$1"; }
port_open() { (exec 3<>/dev/tcp/127.0.0.1/18097) 2>/dev/null; }
start_listener() {
  ! port_open || return 1
  nc -lk 127.0.0.1 18097 >/dev/null &
  listener=$!
  for _ in $(seq 1 50); do
    ! port_open || break
    sleep 0.1
  done
  kill -0 "$listener" 2>/dev/null && port_open
}
world_readable() { [ -s "$1" ] && (( 8#$(stat -c %a "$1") & 4 )); }

if ! start_listener; then
  echo "FAIL: the loopback listener on 127.0.0.1:18097 did not start (is the port in use?)"
  exit 1
fi
serve pq_run pq PQ_TLS_DIR="$work/pq_run/tls"
check "gradle pq: exits 0 when the port accepts a connection (no http health call)" passed
run=$(grep '^docker run' "$CASE/docker.log" | head -1)
check "gradle pq: the container is named fscache-pq" contains "$run" "--name fscache-pq "
check "gradle pq: host port 18097 is bound on 127.0.0.1" contains "$run" "127.0.0.1:18097:"
check "gradle pq: PQ_TLS_DIR is mounted read-only at /tls" contains "$run" "-v $CASE/tls:/tls:ro"
check "gradle pq: the image is never pulled" contains "$run" " --pull=never "
check "gradle pq: the container runs IMAGE_REF itself" ends_with "$run" " $ID"
check "gradle pq: nothing is tagged" not logged docker.log '^docker tag'
check "gradle pq: no image is inspected" not logged docker.log '^docker image'
check "gradle pq: no --env-file" not contains "$run" "--env-file"
for setting in FSCACHE_ANONYMOUS_LEVEL=readwrite FSCACHE_TLS_POST_QUANTUM_ONLY=1 FSCACHE_TLS_CERT=/tls/cert.pem \
  FSCACHE_TLS_KEY=/tls/key.pem; do
  check "gradle pq: the container environment has -e $setting" contains "$run " " -e $setting "
done
check "gradle pq: a ready server prints no docker logs and removes nothing" not logged docker.log '^docker \(logs\|rm\)'
check "gradle pq: cert.pem is made in PQ_TLS_DIR, world-readable" world_readable "$CASE/tls/cert.pem"
check "gradle pq: key.pem is made in PQ_TLS_DIR, world-readable" world_readable "$CASE/tls/key.pem"
check "gradle pq: the key is a P-256 key" grep -qiE 'prime256v1|P-256' "$CASE/openssl.log"
check "gradle pq: a subject alternative name is DNS:localhost" logged openssl.log 'DNS:localhost'
check "gradle pq: a subject alternative name is IP:127.0.0.1" logged openssl.log 'IP:127.0.0.1'
check "gradle pq: the certificate is valid for a couple of days (-days 2 to 7)" \
  grep -qE -- '-days [2-7]( |$)' "$CASE/openssl.log"
check "gradle pq: openssl writes the certificate into PQ_TLS_DIR as cert.pem" logged openssl.log "$CASE/tls/cert.pem"
check "gradle pq: openssl writes the key into PQ_TLS_DIR as key.pem" logged openssl.log "$CASE/tls/key.pem"

mkdir -p "$work/pq_keep/tls"
echo OLDCERT >"$work/pq_keep/tls/cert.pem"
echo OLDKEY >"$work/pq_keep/tls/key.pem"
serve pq_keep pq PQ_TLS_DIR="$work/pq_keep/tls"
check "gradle pq: a run with an existing certificate exits 0" passed
check "gradle pq: an existing cert.pem is not overwritten" [ "$(cat "$CASE/tls/cert.pem")" = OLDCERT ]
check "gradle pq: an existing key.pem is not overwritten" [ "$(cat "$CASE/tls/key.pem")" = OLDKEY ]
check "gradle pq: openssl is not run for an existing certificate" [ ! -s "$CASE/openssl.log" ]

short=sha256:$(printf 'b%.0s' $(seq 1 63))
number=0
for ref in "" fscache:production "$short" "${short}bb" "${short}g" "sha256:$(printf 'B%.0s' $(seq 1 64))" \
  "${ID#sha256:}"; do
  number=$((number + 1))
  serve "ref_$number" pq PQ_TLS_DIR="$work/pq_keep/tls" IMAGE_REF="$ref"
  check "IMAGE_REF '$ref': exit 2" exited 2
  check "IMAGE_REF '$ref': says why on stderr" [ -s "$CASE/err" ]
  check "IMAGE_REF '$ref': docker is never called" [ ! -s "$CASE/docker.log" ]
done

kill "$listener" 2>/dev/null || true
wait "$listener" 2>/dev/null || true
listener=""

serve pq_unset pq PQ_TLS_UNUSED=1
check "gradle pq: PQ_TLS_DIR unset exits 2" exited 2
check "gradle pq: PQ_TLS_DIR unset stops before docker runs" [ ! -s "$CASE/docker.log" ]
echo x >"$work/afile"
serve pq_file pq PQ_TLS_DIR="$work/afile"
check "gradle pq: PQ_TLS_DIR that is not a directory exits 2" exited 2
check "gradle pq: PQ_TLS_DIR that is not a directory stops before docker runs" [ ! -s "$CASE/docker.log" ]
serve pq_missing pq PQ_TLS_DIR="$work/no-such-dir"
check "gradle pq: PQ_TLS_DIR that does not exist exits 2" exited 2
check "gradle pq: PQ_TLS_DIR that does not exist stops before docker runs" [ ! -s "$CASE/docker.log" ]

serve pq_never pq PQ_TLS_DIR="$work/pq_never/tls"
check "gradle pq: a port that never listens exits 1" exited 1
check "gradle pq: a port that never listens prints docker logs" logged docker.log '^docker logs .*fscache-pq'

serve stop stop
check "gradle stop: exits 0" passed
check "gradle stop: removes fscache-pq as well" logged docker.log '^docker rm -f .*fscache-pq'

rm -f "$work/hostbin/docker"
cat >"$work/hostbin/gradlew" <<'SH'
#!/usr/bin/env bash
number=$(grep -c '^gradlew' "$CASE/calls" || true)
state="mod-build=$([ -d module-a/build ] && echo yes || echo no)"
state+=" gradle-build=$([ -d .gradle/x/build ] && echo yes || echo no)"
echo "gradlew|$PWD|$*|${JAVA_TOOL_OPTIONS:-}|${JAVA_HOME:-}|$state" >>"$CASE/calls"
if [ "$number" = 0 ]; then
  echo "stale-build=$([ -d stale-mod/build ] && echo yes || echo no)" >"$CASE/first-build-state"
fi
mkdir -p module-a/build core/build/classes .gradle/x/build
if [ "$number" = 0 ]; then mode=${FAIL_COLD:-}; else mode=${FAIL_WARM:-}; fi
if [ "$mode" = block ]; then
  echo "> Task :core:compileJava"
  printf '%s\n' 'FAILURE: Build failed with an exception.' '' '* What went wrong:' \
    'SSL handshake failed for the cache' '' '* Try:' '> Run with --stacktrace' '' 'BUILD FAILED in 18s'
  exit 1
elif [ "$mode" = plain ]; then
  for line in $(seq 1 40); do echo "line $line"; done
  exit 1
fi
if [ "$number" = 0 ]; then
  while read -r task; do echo "> Task $task"; done <expected-from-cache.txt
elif [ -n "${WARM_TASKS+x}" ]; then
  printf '%b' "$WARM_TASKS"
else
  while read -r task; do echo "> Task $task FROM-CACHE"; done <expected-from-cache.txt
fi
echo "BUILD SUCCESSFUL"
SH
chmod +x "$work/hostbin/gradlew"

invoke_pq() {
  RC=0
  (cd "$CASE/tree" && env JAVA_HOME="$CASE/jdk" PQ_TLS_DIR="$CASE/tls" GITHUB_OUTPUT="$CASE/gh-out" \
    TMPDIR="$CASE/tmp" SCRATCH="$CASE/scratch" "$@" PATH="$work/hostbin:$PATH" \
    bash bin/acceptance-gradle-pq.sh >"$CASE/out" 2>"$CASE/err" </dev/null) || RC=$?
}
run_pq() {
  local name=$1
  shift
  export CASE="$work/$name"
  local tree="$CASE/tree" jdk="$CASE/jdk"
  mkdir -p "$tree/bin" "$tree/bench/gradle-sample" "$jdk/bin" "$jdk/lib/security" "$CASE/tls" "$CASE/tmp"
  mkdir "$CASE/scratch"
  : >"$CASE/calls"
  : >"$CASE/openssl.log"
  cp "$root/bin/acceptance-gradle-pq.sh" "$root/bin/acceptance-err-trap.sh" "$tree/bin/"
  : >"$tree/bin/acceptance-gradle-statusz.java"
  printf ':core:compileJava\n:module-a:compileJava\n:module-c:test\n' \
    >"$tree/bench/gradle-sample/expected-from-cache.txt"
  cp "$work/hostbin/gradlew" "$tree/bench/gradle-sample/gradlew"
  echo CACERTS-FAKE >"$jdk/lib/security/cacerts"
  echo PEM-FAKE >"$CASE/tls/cert.pem"
  cat >"$jdk/bin/keytool" <<'SH'
#!/usr/bin/env bash
store=""; prev=""; for word in "$@"; do [ "$prev" = -keystore ] && store=$word; prev=$word; done
echo "keytool|$*|ks=$store|content=$(head -c 12 "$store" 2>/dev/null)" >>"$CASE/calls"
SH
  cat >"$jdk/bin/java" <<'SH'
#!/usr/bin/env bash
echo "java|$0 $*|${JAVA_TOOL_OPTIONS:-}" >>"$CASE/calls"
printf '%s\n' "${STATUSZ_BODY-{\"tls_key_exchange\":\"post-quantum key exchange only\",\"x\":1\}}"
SH
  chmod +x "$jdk/bin/"*
  : >"$CASE/gh-out"
  [ -z "${PREPARE:-}" ] || "$PREPARE"
  invoke_pq "$@"
}

result_line='results=[{"ac":"REQ-TLS-002-AC7","result":"pass"}]'
no_result() { [ ! -s "$CASE/gh-out" ]; }
says_error() { cat "$CASE/out" "$CASE/err" | grep -q '::error::'; }
output_has() { cat "$CASE/out" "$CASE/err" | grep -q -- "$1"; }
err_has() { grep -q -- "$1" "$CASE/err"; }
err_has_line() { grep -qx -- "$1" "$CASE/err"; }
no_statusz() { ! grep -q '^java|' "$CASE/calls"; }
no_handshake() { [ ! -s "$CASE/openssl.log" ]; }
builds() { [ "$(grep -c '^gradlew' "$CASE/calls")" = "$1" ]; }
exited_nonzero() { [ "$RC" != 0 ]; }

arguments="build --build-cache -PcacheUrl=https://localhost:18097/ --no-daemon --console=plain"
run_pq pq_pass
calls=$CASE/calls
jdk=$CASE/jdk
check "pq script: a clean run exits 0" passed
check "pq script: a pass appends exactly the REQ-TLS-002-AC7 results line" [ "$(cat "$CASE/gh-out")" = "$result_line" ]
keytool=$(grep '^keytool' "$calls" | head -1)
store=$(sed -n 's/.*|ks=\([^|]*\)|.*/\1/p' <<<"$keytool")
check "pq script: keytool imports a certificate" contains "$keytool" "-import"
check "pq script: the certificate imported is PQ_TLS_DIR/cert.pem" contains "$keytool" "-file $CASE/tls/cert.pem"
check "pq script: the trust store password is changeit" contains "$keytool" "-storepass changeit"
check "pq script: the trust store starts as a copy of the JDK's cacerts" contains "$keytool" "content=CACERTS-FAKE"
check "pq script: the trust store is SCRATCH/trust.p12" [ "$store" = "$CASE/scratch/trust.p12" ]
check "pq script: the trust store is left for the caller to remove" [ -f "$CASE/scratch/trust.p12" ]
check "pq script: no scratch directory of its own in TMPDIR" [ -z "$(ls -A "$CASE/tmp")" ]
check "pq script: the build log is pq-build.log directly in SCRATCH" [ -s "$CASE/scratch/pq-build.log" ]
check "pq script: the FROM-CACHE list is pq-from-cache.txt directly in SCRATCH" [ -s "$CASE/scratch/pq-from-cache.txt" ]
check "pq script: the JDK's cacerts is never modified" [ "$(cat "$jdk/lib/security/cacerts")" = CACERTS-FAKE ]
mapfile -t gradle_runs < <(grep '^gradlew' "$calls")
first=${gradle_runs[0]:-none}
second=${gradle_runs[1]:-none}
options="-Djavax.net.ssl.trustStore=$store -Djavax.net.ssl.trustStorePassword=changeit"
here="gradlew|$CASE/tree/bench/gradle-sample|$arguments"
check "pq script: there are two builds" [ "${#gradle_runs[@]}" = 2 ]
check "pq script: build 1 runs ./gradlew in bench/gradle-sample with the https cache on 18097 and --info" \
  contains "$first" "$here --info|"
check "pq script: build 2 runs ./gradlew with the same arguments" contains "$second" "$here|"
check "pq script: build 1 has the trust store in JAVA_TOOL_OPTIONS and JAVA_HOME untouched" \
  contains "$first" "|$options|$jdk|"
check "pq script: build 2 has the trust store in JAVA_TOOL_OPTIONS and JAVA_HOME untouched" \
  contains "$second" "|$options|$jdk|"
check "pq script: no build directory at build 1" ends_with "$first" "mod-build=no gradle-build=no"
check "pq script: build directories go between the builds, but not those under .gradle" \
  ends_with "$second" "mod-build=no gradle-build=yes"
check "pq script: statusz is read with \$JAVA_HOME/bin/java on the single-file program, with the same options" \
  [ "$(grep '^java|' "$calls" | head -1)" = \
  "java|$jdk/bin/java bin/acceptance-gradle-statusz.java https://localhost:18097/statusz|$options" ]
check "pq script: order is build, build, statusz" \
  [ "$(grep -o '^[a-z]*' "$calls" | grep -v '^keytool' | tr '\n' ' ')" = "gradlew gradlew java " ]
check "pq script: the X25519-only handshake is tried with s_client -groups X25519 -tls1_3 -brief" \
  [ "$(cat "$CASE/openssl.log")" = "openssl s_client -connect localhost:18097 -groups X25519 -tls1_3 -brief" ]

for failing in COLD WARM; do
  run_pq "pq_FAIL_$failing" "FAIL_$failing=block"
  count=1
  [ "$failing" != WARM ] || count=2
  check "pq script: a failed $failing build exits non-zero" exited_nonzero
  check "pq script: a failed $failing build prints the FAILURE: heading on stderr" err_has 'What went wrong'
  check "pq script: a failed $failing build prints the reason on stderr" err_has 'SSL handshake failed'
  check "pq script: a failed $failing build's block ends at * Try:" not err_has 'Run with --stacktrace'
  check "pq script: a failed $failing build runs no later build" builds "$count"
  check "pq script: a failed $failing build reads no statusz" no_statusz
  check "pq script: a failed $failing build tries no handshake" no_handshake
  check "pq script: a failed $failing build writes no result" no_result
done
run_pq pq_tail FAIL_COLD=plain
check "pq script: a failed build with no FAILURE: line exits non-zero" exited_nonzero
check "pq script: its last line is on stderr" err_has_line 'line 40'
check "pq script: its 30th line from the end is on stderr" err_has_line 'line 11'
check "pq script: nothing before its last 30 lines" not err_has_line 'line 10'
check "pq script: a plain failed build writes no result" no_result

core='> Task :core:compileJava FROM-CACHE\n'
module_a='> Task :module-a:compileJava FROM-CACHE\n'
module_c='> Task :module-c:test FROM-CACHE\n'
run_pq pq_missing "WARM_TASKS=$core$module_a"
check "pq script: a missing FROM-CACHE task exits 1" exited 1
check "pq script: a missing FROM-CACHE task prints ::error::" says_error
check "pq script: a missing FROM-CACHE task stops before statusz" no_statusz
check "pq script: a missing FROM-CACHE task writes no result" no_result
run_pq pq_extra "WARM_TASKS=$core$module_a$module_c> Task :other FROM-CACHE\n"
check "pq script: an unlisted FROM-CACHE task exits 1" exited 1
check "pq script: an unlisted FROM-CACHE task prints ::error::" says_error
check "pq script: an unlisted FROM-CACHE task writes no result" no_result
run_pq pq_miss "WARM_TASKS=$core> Task :module-a:compileJava\n$module_c"
check "pq script: an expected task that was executed exits 1" exited 1
check "pq script: an expected task that was executed prints ::error::" says_error
check "pq script: an expected task that was executed writes no result" no_result
run_pq pq_sorted "WARM_TASKS=$module_c$core$module_a"
check "pq script: the FROM-CACHE list is compared sorted, so log order does not matter" passed
run_pq pq_none WARM_TASKS=
check "pq script: a second build with no FROM-CACHE line exits 1" exited 1
check "pq script: no FROM-CACHE line prints ::error:: about the restore on stderr" \
  grep -q '::error::.*\(restore\|FROM-CACHE\|task\)' "$CASE/err"
check "pq script: no FROM-CACHE line reads no statusz" no_statusz
check "pq script: no FROM-CACHE line tries no handshake" no_handshake
check "pq script: no FROM-CACHE line writes no result" no_result

stale_dirs() {
  local sample=$CASE/tree/bench/gradle-sample
  mkdir -p "$sample/stale-mod/build" "$sample/.gradle/keep/build"
  echo old >"$sample/stale-mod/build/old.txt"
  echo keep >"$sample/.gradle/keep/build/keep.txt"
}
PREPARE=stale_dirs run_pq pq_stale
check "pq script: a run over stale build directories exits 0" passed
check "pq script: a stale build directory is gone at the first build" \
  [ "$(cat "$CASE/first-build-state")" = "stale-build=no" ]
check "pq script: a build directory under .gradle is left alone" \
  [ -f "$CASE/tree/bench/gradle-sample/.gradle/keep/build/keep.txt" ]

run_pq pq_classic STATUSZ_BODY='{"tls_key_exchange":"classical"}'
check "pq script: a statusz that does not say post-quantum only exits 1" exited 1
check "pq script: a classical statusz prints ::error::" says_error
check "pq script: a classical statusz tries no handshake" no_handshake
check "pq script: a classical statusz writes no result" no_result
run_pq pq_nobody STATUSZ_BODY=''
check "pq script: an empty statusz body exits 1" exited 1
check "pq script: an empty statusz body prints ::error::" says_error
check "pq script: an empty statusz body writes no result" no_result

only='"tls_key_exchange":"post-quantum key exchange only"'
for variant in "nested:{\"previous\":{$only}}" \
  "other_top:{\"tls_key_exchange\":\"default\",\"previous\":{$only}}" \
  "not_json:error: $only" "cut_off:{$only,"; do
  label=${variant%%:*}
  run_pq "pq_$label" "STATUSZ_BODY=${variant#*:}"
  check "pq script: statusz $label exits 1" exited 1
  check "pq script: statusz $label prints ::error::" says_error
  check "pq script: statusz $label tries no handshake" no_handshake
  check "pq script: statusz $label writes no result" no_result
done
run_pq pq_indented STATUSZ_BODY=$'{\n  "previous": {"tls_key_exchange": "default"},\n  '"${only/:/: }"$'\n}'
check "pq script: an indented statusz with the top-level field passes" passed
check "pq script: an indented statusz writes a result" [ -s "$CASE/gh-out" ]

run_pq pq_est S_CLIENT=established
check "pq script: a handshake that prints CONNECTION ESTABLISHED exits 1" exited 1
check "pq script: an established handshake prints ::error::" says_error
check "pq script: an established handshake writes no result" no_result
run_pq pq_est1 S_CLIENT=established S_CLIENT_RC=1
check "pq script: an established handshake is a failure even when s_client exits 1" exited 1
check "pq script: established with s_client exit 1 prints ::error::" says_error
check "pq script: established with s_client exit 1 writes no result" no_result
run_pq pq_ref0 S_CLIENT=refused S_CLIENT_RC=0
check "pq script: a refused handshake passes even when s_client exits 0" passed
check "pq script: a refusal with s_client exit 0 writes a result" [ -s "$CASE/gh-out" ]
run_pq pq_ref32 S_CLIENT=refused32
check "pq script: the newer openssl wording of the handshake failure alert is a refusal" passed
check "pq script: the newer wording writes a result" [ -s "$CASE/gh-out" ]
for answer in noserver otheralert silent; do
  run_pq "pq_$answer" "S_CLIENT=$answer"
  check "pq script: s_client $answer is no refusal: exit 1" exited 1
  check "pq script: s_client $answer prints ::error::" says_error
  check "pq script: s_client $answer writes no result" no_result
done

run_pq pq_append
echo 'earlier=1' >"$CASE/gh-out"
invoke_pq
check "pq script: the results line is appended to GITHUB_OUTPUT" \
  [ "$(cat "$CASE/gh-out")" = "earlier=1"$'\n'"$result_line" ]

strict_keytool() {
  cat >"$CASE/jdk/bin/keytool" <<'SH'
#!/usr/bin/env bash
store=""; prev=""; for word in "$@"; do [ "$prev" = -keystore ] && store=$word; prev=$word; done
echo "keytool|$*|ks=$store|content=$(head -c 12 "$store" 2>/dev/null)" >>"$CASE/calls"
[ "${FAIL_KEYTOOL:-}" = silent ] && exit 1
if [ "${FAIL_KEYTOOL:-}" = loud ]; then echo "keytool error: java.io.IOException: boom for the test"; exit 1; fi
if [ -e "$store" ] && [ "$(( 8#$(stat -c %a "$store") & 128 ))" = 0 ]; then
  echo "keytool error: java.io.FileNotFoundException: $store (Permission denied)"; exit 1
fi
SH
}
readonly_cacerts() {
  strict_keytool
  chmod 0444 "$CASE/jdk/lib/security/cacerts"
}
PREPARE=readonly_cacerts run_pq pq_ro
check "pq script: a read-only (0444) cacerts still gives a trust store keytool can write, exit 0" passed
check "pq script: a read-only cacerts run writes a result" [ -s "$CASE/gh-out" ]
PREPARE=strict_keytool run_pq pq_loud FAIL_KEYTOOL=loud
check "pq script: a failing keytool exits non-zero" exited_nonzero
check "pq script: a keytool error line on stdout reaches the output" \
  output_has 'keytool error: java.io.IOException: boom for the test'
PREPARE=strict_keytool run_pq pq_trap FAIL_KEYTOOL=silent
line=$(grep -n 'bin/keytool' "$root/bin/acceptance-gradle-pq.sh" | head -1 | cut -d: -f1)
names_keytool() {
  grep '^::error::' "$CASE/err" | grep 'acceptance-gradle-pq\.sh' | grep -E "(^|[^0-9])$line([^0-9]|\$)" |
    grep -q keytool
}
check "pq script: a silent keytool failure exits non-zero" exited_nonzero
check "pq script: it gives an ::error:: line with the script name, line $line and the command text" names_keytool
exit $((fails > 0))
