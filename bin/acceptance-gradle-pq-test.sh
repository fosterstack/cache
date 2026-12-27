#!/usr/bin/env bash
# proves: REQ-TLS-002-AC7
# bin/acceptance-serve.sh (the `gradle pq` case) and bin/acceptance-gradle-pq.sh with stand-ins in scratch trees: a fake
# docker and openssl that log their arguments, a fake JAVA_HOME with keytool and java, a fake gradlew. Nothing real runs.
# The only real socket is a loopback listener on 18097, started here to stand for the post-quantum server's port.
set -euo pipefail
root=${ACC_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
S=$(mktemp -d -t cache5-pqtest.XXXXXX)
LPID=""
trap '[ -z "$LPID" ] || kill "$LPID" 2>/dev/null || true; [ -d "$S" ] && rm -rf -- "$S"' EXIT
fails=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1 -- $2"; fails=$((fails + 1)); }
ID=sha256:$(printf 'b%.0s' $(seq 1 64))
mkdir -p "$S/hostbin"

############################ R4: acceptance-serve.sh gradle pq ############################
cat >"$S/hostbin/docker" <<'SH'
#!/usr/bin/env bash
echo "docker $*" >>"$CASE/docker.log"
case "$1" in
  run) cat >>"$CASE/docker.log" ;;
  image) echo "$FAKE_ID" ;;
esac
exit 0
SH
cat >"$S/hostbin/openssl" <<'SH'
#!/usr/bin/env bash
echo "openssl $*" >>"$CASE/openssl.log"
case "${1:-}" in
  s_client)
    case "${S_CLIENT:-refused}" in
      refused) echo "40A7753E5E7C0000:error:0A000410:SSL routines:ssl3_read_bytes:sslv3 alert handshake failure:../ssl/record/rec_layer_s3.c:1599:SSL alert number 40" >&2; exit "${S_CLIENT_RC:-1}" ;;
      refused32) echo "40A7753E5E7C0000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:ssl/record/rec_layer_s3.c:865:SSL alert number 40" >&2; exit 1 ;;
      noserver) printf '%s\n' "40A7753E5E7C0000:error:8000006F:system library:BIO_connect:Connection refused:../crypto/bio/bio_sock2.c:114:calling connect()" \
        "40A7753E5E7C0000:error:10000067:BIO routines:BIO_connect:connect error:../crypto/bio/bio_sock2.c:116:" "connect:errno=111" >&2; exit 1 ;;
      otheralert) echo "40A7753E5E7C0000:error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:../ssl/record/rec_layer_s3.c:1599:SSL alert number 70" >&2; exit 1 ;;
      silent) exit 1 ;;
      *) echo "CONNECTION ESTABLISHED"; echo "Protocol version: TLSv1.3"; exit "${S_CLIENT_RC:-0}" ;;
    esac ;;
esac
prev=""
for a in "$@"; do
  case "$prev" in -out|-keyout) printf 'fake-%s\n' "$prev" >"$a"; chmod 600 "$a" ;; esac
  prev=$a
done
exit 0
SH
chmod +x "$S/hostbin/"*

serve() { # NAME [VAR=VALUE...] -> runs `acceptance-serve.sh gradle pq` (env -i style for PQ_TLS_DIR)
  local n=$1; shift
  export CASE="$S/$n" FAKE_ID=$ID; local t="$CASE/tree"
  mkdir -p "$t/bin" "$CASE/tls"; : >"$CASE/docker.log"; : >"$CASE/openssl.log"
  cp "$root/bin/acceptance-serve.sh" "$root/bin/acceptance-err-trap.sh" "$t/bin/"
  RC=0
  (cd "$t" && env "$@" IMAGE_REF=$ID PATH="$S/hostbin:$PATH" bash bin/acceptance-serve.sh gradle pq \
    >"$CASE/out" 2>"$CASE/err" </dev/null) || RC=$?
}
free=1
python3 -c 'import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("127.0.0.1",18097))' 2>/dev/null || free=0

if [ "$free" = 1 ]; then
  cat >"$S/listen.py" <<'PY'
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 18097)); s.listen(8)
open(sys.argv[1], "w").write("up")
while True:
    c, _ = s.accept(); c.close()
PY
  python3 "$S/listen.py" "$S/listening" & LPID=$!
  for _ in $(seq 1 50); do [ -e "$S/listening" ] && break; sleep 0.1; done
  serve pq_run PQ_TLS_DIR="$S/pq_run/tls"
  log=$(cat "$S/pq_run/docker.log")
  [ "$RC" = 0 ] && ok "gradle pq: exits 0 when the port accepts a connection (no http health call)" ||
    bad "gradle pq: exits 0 when the port accepts a connection" "exit $RC: $(tail -2 "$S/pq_run/err" | tr '\n' ' ')"
  run=$(grep '^docker run' "$S/pq_run/docker.log" | head -1)
  [[ "$run" == *"--name fscache-pq"* ]] && ok "gradle pq: the container is named fscache-pq" || bad "gradle pq: the container is named fscache-pq" "$run"
  [[ "$run" == *"127.0.0.1:18097:"* ]] && ok "gradle pq: host port 18097 is bound on 127.0.0.1" || bad "gradle pq: host port 18097 is bound on 127.0.0.1" "$run"
  [[ "$run" == *"-v $S/pq_run/tls:/tls:ro"* ]] && ok "gradle pq: PQ_TLS_DIR is mounted read-only at /tls" || bad "gradle pq: PQ_TLS_DIR is mounted read-only at /tls" "$run"
  for e in FSCACHE_ANONYMOUS_LEVEL=readwrite FSCACHE_TLS_POST_QUANTUM_ONLY=1 FSCACHE_TLS_CERT=/tls/cert.pem FSCACHE_TLS_KEY=/tls/key.pem; do
    grep -qx -- "$e" <<<"$log" || grep -q -- "-e $e" <<<"$log" || grep -q -- "--env $e" <<<"$log" &&
      ok "gradle pq: the container environment has $e" || bad "gradle pq: the container environment has $e" "$log"
  done
  grep -q 'docker run .*localhost/fscache-serve-candidate' <<<"$log" && ok "gradle pq: starts the tagged candidate image" ||
    bad "gradle pq: starts the tagged candidate image" "$run"
  grep -qE '^docker (logs|rm)' <<<"$log" && bad "gradle pq: a ready server needs no docker logs and no removal" "$log" ||
    ok "gradle pq: a ready server prints no docker logs and removes nothing"
  c=$S/pq_run/tls/cert.pem k=$S/pq_run/tls/key.pem
  if [ -s "$c" ] && [ -s "$k" ] && [ "$(( 8#$(stat -c %a "$c") & 4 ))" != 0 ] && [ "$(( 8#$(stat -c %a "$k") & 4 ))" != 0 ]; then
    ok "gradle pq: cert.pem and key.pem are made in PQ_TLS_DIR, world-readable"
  else bad "gradle pq: cert.pem and key.pem are made in PQ_TLS_DIR, world-readable" "$(ls -l "$S/pq_run/tls" | tr '\n' '|')"; fi
  o=$(cat "$S/pq_run/openssl.log")
  grep -qiE 'prime256v1|P-256' <<<"$o" && ok "gradle pq: the key is a P-256 key" || bad "gradle pq: the key is a P-256 key" "$o"
  grep -q 'DNS:localhost' <<<"$o" && grep -q 'IP:127.0.0.1' <<<"$o" &&
    ok "gradle pq: subject alternative names are DNS:localhost and IP:127.0.0.1" || bad "gradle pq: subject alternative names DNS:localhost and IP:127.0.0.1" "$o"
  grep -qE -- '-days [2-7]( |$)' <<<"$o" && ok "gradle pq: the certificate is valid for a couple of days" ||
    bad "gradle pq: the certificate is valid for a couple of days (-days 2 to 7)" "$o"
  grep -q "$S/pq_run/tls/cert.pem" <<<"$o" && grep -q "$S/pq_run/tls/key.pem" <<<"$o" &&
    ok "gradle pq: openssl writes into PQ_TLS_DIR as cert.pem and key.pem" || bad "gradle pq: openssl writes into PQ_TLS_DIR as cert.pem and key.pem" "$o"

  rm -rf -- "$S/pq_keep"; mkdir -p "$S/pq_keep/tls"; echo OLDCERT >"$S/pq_keep/tls/cert.pem"; echo OLDKEY >"$S/pq_keep/tls/key.pem"
  # placed before the run, so the case is set up by hand
  export CASE="$S/pq_keep" FAKE_ID=$ID; mkdir -p "$CASE/tree/bin"; : >"$CASE/docker.log"; : >"$CASE/openssl.log"
  cp "$root/bin/acceptance-serve.sh" "$root/bin/acceptance-err-trap.sh" "$CASE/tree/bin/"
  RC=0; (cd "$CASE/tree" && env PQ_TLS_DIR="$CASE/tls" IMAGE_REF=$ID PATH="$S/hostbin:$PATH" bash bin/acceptance-serve.sh gradle pq >/dev/null 2>&1 </dev/null) || RC=$?
  [ "$RC" = 0 ] && [ "$(cat "$CASE/tls/cert.pem")" = OLDCERT ] && [ "$(cat "$CASE/tls/key.pem")" = OLDKEY ] && [ ! -s "$CASE/openssl.log" ] &&
    ok "gradle pq: existing cert.pem and key.pem are not overwritten (openssl not run)" ||
    bad "gradle pq: existing cert.pem and key.pem are not overwritten" "exit $RC: $(cat "$CASE/tls/cert.pem") / $(cat "$CASE/openssl.log")"
  kill "$LPID" 2>/dev/null || true; wait "$LPID" 2>/dev/null || true; LPID=""
else
  echo "ok: skipped the pq port cases, 127.0.0.1:18097 is in use on this host"
fi

# unset or non-directory PQ_TLS_DIR: exit 2 before docker runs
serve pq_unset PQ_TLS_UNUSED=1
[ "$RC" = 2 ] && [ ! -s "$S/pq_unset/docker.log" ] && ok "gradle pq: PQ_TLS_DIR unset exits 2 before docker runs" ||
  bad "gradle pq: PQ_TLS_DIR unset exits 2 before docker runs" "exit $RC: $(head -1 "$S/pq_unset/docker.log")"
echo x >"$S/afile"
serve pq_file PQ_TLS_DIR="$S/afile"
[ "$RC" = 2 ] && [ ! -s "$S/pq_file/docker.log" ] && ok "gradle pq: PQ_TLS_DIR that is not a directory exits 2 before docker runs" ||
  bad "gradle pq: PQ_TLS_DIR that is not a directory exits 2 before docker runs" "exit $RC: $(head -1 "$S/pq_file/docker.log")"
serve pq_missing PQ_TLS_DIR="$S/no-such-dir"
[ "$RC" = 2 ] && [ ! -s "$S/pq_missing/docker.log" ] && ok "gradle pq: PQ_TLS_DIR that does not exist exits 2 before docker runs" ||
  bad "gradle pq: PQ_TLS_DIR that does not exist exits 2 before docker runs" "exit $RC"

# never listening: docker logs printed, exit 1 (takes up to 10 seconds)
if [ "$free" = 1 ]; then
  serve pq_never PQ_TLS_DIR="$S/pq_never/tls"
  [ "$RC" = 1 ] && grep -q '^docker logs .*fscache-pq' "$S/pq_never/docker.log" &&
    ok "gradle pq: a port that never listens prints docker logs and exits 1" ||
    bad "gradle pq: a port that never listens prints docker logs and exits 1" "exit $RC: $(grep -c . "$S/pq_never/docker.log") docker lines"
fi

# stop removes fscache-pq too
export CASE="$S/stop" FAKE_ID=$ID; mkdir -p "$CASE/tree/bin"; : >"$CASE/docker.log"
cp "$root/bin/acceptance-serve.sh" "$root/bin/acceptance-err-trap.sh" "$CASE/tree/bin/"
RC=0; (cd "$CASE/tree" && env PATH="$S/hostbin:$PATH" bash bin/acceptance-serve.sh gradle stop >/dev/null 2>&1 </dev/null) || RC=$?
[ "$RC" = 0 ] && grep -q '^docker rm -f .*fscache-pq' "$CASE/docker.log" &&
  ok "gradle stop: removes fscache-pq as well" || bad "gradle stop: removes fscache-pq as well" "exit $RC: $(cat "$CASE/docker.log")"

############################ R5: acceptance-gradle-pq.sh ############################
rm -f "$S/hostbin/docker"
cat >"$S/hostbin/gradlew" <<'SH'
#!/usr/bin/env bash
# logs: gradlew|cwd|args|JAVA_TOOL_OPTIONS|JAVA_HOME|state-of-build-dirs
n=$(grep -c '^gradlew' "$CASE/calls" || true)
echo "gradlew|$PWD|$*|${JAVA_TOOL_OPTIONS:-}|${JAVA_HOME:-}|mod-build=$([ -d module-a/build ] && echo yes || echo no) gradle-build=$([ -d .gradle/x/build ] && echo yes || echo no)" >>"$CASE/calls"
if [ "$n" = 0 ]; then echo "stale-build=$([ -d stale-mod/build ] && echo yes || echo no)" >"$CASE/first-build-state"; fi
mkdir -p module-a/build core/build/classes .gradle/x/build
if [ "$n" = 0 ]; then mode=${FAIL_COLD:-}; else mode=${FAIL_WARM:-}; fi
if [ "$mode" = block ]; then
  echo "> Task :core:compileJava"
  printf 'FAILURE: Build failed with an exception.\n\n* What went wrong:\nSSL handshake failed for the cache\n\n* Try:\n> Run with --stacktrace\n\nBUILD FAILED in 18s\n'
  exit 1
elif [ "$mode" = plain ]; then
  for i in $(seq 1 40); do echo "line $i"; done
  exit 1
fi
if [ "$n" = 0 ]; then
  while read -r t; do echo "> Task $t"; done <expected-from-cache.txt
else
  if [ -n "${WARM_TASKS+x}" ]; then printf '%b' "$WARM_TASKS"; else while read -r t; do echo "> Task $t FROM-CACHE"; done <expected-from-cache.txt; fi
fi
echo "BUILD SUCCESSFUL"
SH
chmod +x "$S/hostbin/gradlew"

runpq() { # NAME [VAR=VALUE...]
  local n=$1; shift
  export CASE="$S/$n"; local t="$CASE/tree" j="$CASE/jdk"
  mkdir -p "$t/bin" "$t/bench/gradle-sample" "$j/bin" "$j/lib/security" "$CASE/tls" "$CASE/tmp"
  : >"$CASE/calls"; : >"$CASE/openssl.log"
  sed -E "s#(^|[ \"'>=(])/tmp/#\1$CASE/tmp/#g" "$root/bin/acceptance-gradle-pq.sh" >"$t/bin/acceptance-gradle-pq.sh"; : >"$t/bin/acceptance-gradle-statusz.java"
  printf ':core:compileJava\n:module-a:compileJava\n:module-c:test\n' >"$t/bench/gradle-sample/expected-from-cache.txt"
  cp "$S/hostbin/gradlew" "$t/bench/gradle-sample/gradlew"
  sed -E "s#(^|[ \"'>=(])/tmp/#\1$CASE/tmp/#g" "$root/bin/acceptance-err-trap.sh" >"$t/bin/acceptance-err-trap.sh"
  echo CACERTS-FAKE >"$j/lib/security/cacerts"; echo PEM-FAKE >"$CASE/tls/cert.pem"
  cat >"$j/bin/keytool" <<'SH'
#!/usr/bin/env bash
ks=""; prev=""; for a in "$@"; do [ "$prev" = -keystore ] && ks=$a; prev=$a; done
echo "keytool|$*|ks=$ks|content=$(head -c 12 "$ks" 2>/dev/null)" >>"$CASE/calls"
SH
  cat >"$j/bin/java" <<'SH'
#!/usr/bin/env bash
echo "java|$0 $*|${JAVA_TOOL_OPTIONS:-}" >>"$CASE/calls"
printf '%s\n' "${STATUSZ_BODY-{\"tls_key_exchange\":\"post-quantum key exchange only\",\"x\":1\}}"
SH
  chmod +x "$j/bin/"*
  : >"$CASE/gh-out"
  if [ -n "${PRE:-}" ]; then "$PRE" "$t/bench/gradle-sample"; fi
  RC=0
  (cd "$t" && env JAVA_HOME="$j" PQ_TLS_DIR="$CASE/tls" GITHUB_OUTPUT="$CASE/gh-out" TMPDIR="$CASE/tmp" "$@" \
    PATH="$S/hostbin:$PATH" bash bin/acceptance-gradle-pq.sh >"$CASE/out" 2>"$CASE/err" </dev/null) || RC=$?
}
# openssl on PATH logs through the openssl.log of the case
ARGS="build --build-cache -PcacheUrl=https://localhost:18097/ --no-daemon --console=plain"
runpq pq_pass
c=$S/pq_pass/calls; j=$S/pq_pass/jdk
[ "$RC" = 0 ] && ok "pq script: a clean run exits 0" || bad "pq script: a clean run exits 0" "exit $RC: $(tail -3 "$S/pq_pass/err" | tr '\n' ' ')"
[ "$(cat "$S/pq_pass/gh-out")" = 'results=[{"ac":"REQ-TLS-002-AC7","result":"pass"}]' ] &&
  ok "pq script: a pass appends exactly the REQ-TLS-002-AC7 results line" || bad "pq script: a pass appends exactly the results line" "got: $(cat "$S/pq_pass/gh-out")"
kt=$(grep '^keytool' "$c" | head -1)
ks=$(sed -n 's/.*|ks=\([^|]*\)|.*/\1/p' <<<"$kt")
[[ "$kt" == *-import* && "$kt" == *"-file $S/pq_pass/tls/cert.pem"* && "$kt" == *"-storepass changeit"* ]] &&
  ok "pq script: keytool imports PQ_TLS_DIR/cert.pem into a trust store with password changeit" ||
  bad "pq script: keytool imports PQ_TLS_DIR/cert.pem with password changeit" "$kt"
[[ "$kt" == *"content=CACERTS-FAKE"* ]] && [[ "$ks" == "$S/pq_pass/tmp/"* ]] && [ "$ks" != "$j/lib/security/cacerts" ] &&
  ok "pq script: the trust store is a copy of the JDK's cacerts in a mktemp directory, the JDK's own is untouched" ||
  bad "pq script: the trust store is a copy of cacerts in a mktemp directory" "$kt"
[ "$(cat "$j/lib/security/cacerts")" = CACERTS-FAKE ] || bad "pq script: the JDK's cacerts is never modified" "changed"
mapfile -t gl < <(grep '^gradlew' "$c")
want_jto="-Djavax.net.ssl.trustStore=$ks -Djavax.net.ssl.trustStorePassword=changeit"
[ "${#gl[@]}" = 2 ] && [[ "${gl[0]}" == "gradlew|$S/pq_pass/tree/bench/gradle-sample|$ARGS --info|"* ]] &&
  ok "pq script: build 1 runs ./gradlew in bench/gradle-sample with the cache over https on 18097 and --info" ||
  bad "pq script: build 1 runs ./gradlew in bench/gradle-sample with the https cache URL and --info" "${gl[0]:-none}"
[[ "${gl[1]:-}" == "gradlew|$S/pq_pass/tree/bench/gradle-sample|$ARGS"* ]] &&
  ok "pq script: build 2 runs ./gradlew with the same arguments" || bad "pq script: build 2 runs ./gradlew with the same arguments" "${gl[1]:-none}"
[ -n "$ks" ] && [[ "${gl[0]:-}" == *"|$want_jto|$j|"* && "${gl[1]:-}" == *"|$want_jto|$j|"* ]] &&
  ok "pq script: both builds run with JAVA_TOOL_OPTIONS naming the trust store and changeit, and JAVA_HOME untouched" ||
  bad "pq script: both builds run with JAVA_TOOL_OPTIONS naming the trust store and changeit" "${gl[0]:-none}"
[[ "${gl[0]:-}" == *"mod-build=no gradle-build=no" && "${gl[1]:-}" == *"mod-build=no gradle-build=yes" ]] &&
  ok "pq script: build directories are removed between the builds, but not those under .gradle" ||
  bad "pq script: build directories are removed between the builds, but not those under .gradle" "${gl[1]:-none}"
jv=$(grep '^java|' "$c" | head -1)
[ "$jv" = "java|$j/bin/java bin/acceptance-gradle-statusz.java https://localhost:18097/statusz|$want_jto" ] &&
  ok "pq script: statusz is read with \$JAVA_HOME/bin/java on the single-file program, with the same JAVA_TOOL_OPTIONS" ||
  bad "pq script: statusz is read with \$JAVA_HOME/bin/java on the single-file program" "$jv"
[ "$(grep -o '^[a-z]*' "$c" | grep -v '^keytool' | tr '\n' ' ')" = "gradlew gradlew java " ] &&
  ok "pq script: order is build, build, statusz (then the refusal)" || bad "pq script: order is build, build, statusz" "$(cut -c1-30 "$c" | tr '\n' '|')"
sc=$(cat "$S/pq_pass/openssl.log")
[ "$sc" = "openssl s_client -connect localhost:18097 -groups X25519 -tls1_3 -brief" ] &&
  ok "pq script: the X25519-only handshake is tried with s_client -connect localhost:18097 -groups X25519 -tls1_3 -brief" ||
  bad "pq script: the X25519-only handshake command" "$sc"


nores() { [ ! -s "$S/$1/gh-out" ]; }
errs() { cat "$S/$1/out" "$S/$1/err"; }
# a failing build: Gradle's failure text on stderr, non-zero, nothing later runs, no result line
for m in FAIL_COLD FAIL_WARM; do
  runpq "pq_$m" "$m=block"
  nb=$(grep -c '^gradlew' "$S/pq_$m/calls"); want=1; [ "$m" = FAIL_WARM ] && want=2
  [ "$RC" != 0 ] && grep -q 'What went wrong' "$S/pq_$m/err" && grep -q 'SSL handshake failed' "$S/pq_$m/err" &&
    ! grep -q 'Run with --stacktrace' "$S/pq_$m/err" && [ "$nb" = "$want" ] && ! grep -q '^java|' "$S/pq_$m/calls" &&
    [ ! -s "$S/pq_$m/openssl.log" ] && nores "pq_$m" &&
    ok "pq script: a failed ${m#FAIL_} build exits non-zero, prints the FAILURE: block to * Try: on stderr, runs nothing later, writes no result" ||
    bad "pq script: a failed ${m#FAIL_} build exits non-zero with Gradle's failure block, nothing later" "exit $RC, $nb builds"
done
runpq pq_tail FAIL_COLD=plain
[ "$RC" != 0 ] && grep -qx 'line 40' "$S/pq_tail/err" && grep -qx 'line 11' "$S/pq_tail/err" && ! grep -qx 'line 10' "$S/pq_tail/err" &&
  nores pq_tail && ok "pq script: a failed build with no FAILURE: line prints the last 30 lines on stderr" ||
  bad "pq script: a failed build with no FAILURE: line prints the last 30 lines on stderr" "exit $RC"

# the FROM-CACHE list of the second build must equal the expected list, sorted
runpq pq_missing WARM_TASKS='> Task :core:compileJava FROM-CACHE\n> Task :module-a:compileJava FROM-CACHE\n'
[ "$RC" = 1 ] && errs pq_missing | grep -q '::error::' && ! grep -q '^java|' "$S/pq_missing/calls" && nores pq_missing &&
  ok "pq script: a missing FROM-CACHE task exits 1 with ::error:: before statusz, no result" ||
  bad "pq script: a missing FROM-CACHE task exits 1 with ::error:: before statusz" "exit $RC"
runpq pq_extra WARM_TASKS='> Task :core:compileJava FROM-CACHE\n> Task :module-a:compileJava FROM-CACHE\n> Task :module-c:test FROM-CACHE\n> Task :other FROM-CACHE\n'
[ "$RC" = 1 ] && errs pq_extra | grep -q '::error::' && nores pq_extra &&
  ok "pq script: an unlisted FROM-CACHE task exits 1 with ::error::" || bad "pq script: an unlisted FROM-CACHE task exits 1 with ::error::" "exit $RC"
runpq pq_miss WARM_TASKS='> Task :core:compileJava FROM-CACHE\n> Task :module-a:compileJava\n> Task :module-c:test FROM-CACHE\n'
[ "$RC" = 1 ] && errs pq_miss | grep -q '::error::' && nores pq_miss &&
  ok "pq script: an expected task that was executed, not restored, exits 1 with ::error::" || bad "pq script: an expected task that was executed exits 1" "exit $RC"
runpq pq_sorted WARM_TASKS='> Task :module-c:test FROM-CACHE\n> Task :core:compileJava FROM-CACHE\n> Task :module-a:compileJava FROM-CACHE\n'
[ "$RC" = 0 ] && ok "pq script: the FROM-CACHE list is compared sorted, so log order does not matter" ||
  bad "pq script: the FROM-CACHE list is compared sorted" "exit $RC: $(errs pq_sorted | tail -2 | tr '\n' ' ')"

# F2: a second build that restores no task at all still compares and fails with ::error::
runpq pq_none WARM_TASKS=''
[ "$RC" = 1 ] && grep -q '::error::.*restore\|::error::.*FROM-CACHE\|::error::.*task' "$S/pq_none/err" && ! grep -q '^java|' "$S/pq_none/calls" &&
  [ ! -s "$S/pq_none/openssl.log" ] && nores pq_none &&
  ok "pq script: a second build with no FROM-CACHE line exits 1 with ::error:: on stderr, no statusz, no handshake, no result" ||
  bad "pq script: a second build with no FROM-CACHE line exits 1 with ::error:: on stderr" "exit $RC: $(tail -2 "$S/pq_none/err" | tr '\n' ' ')"

# F1: build directories left by the earlier suite step are removed before the first build, those under .gradle are not
stale_dirs() { mkdir -p "$1/stale-mod/build" "$1/.gradle/keep/build"; echo old >"$1/stale-mod/build/old.txt"; echo keep >"$1/.gradle/keep/build/keep.txt"; }
PRE=stale_dirs runpq pq_stale
[ "$RC" = 0 ] && [ "$(cat "$S/pq_stale/first-build-state")" = "stale-build=no" ] &&
  ok "pq script: a stale build directory is gone at the first build" ||
  bad "pq script: a stale build directory is gone at the first build" "exit $RC: $(cat "$S/pq_stale/first-build-state")"
[ -f "$S/pq_stale/tree/bench/gradle-sample/.gradle/keep/build/keep.txt" ] &&
  ok "pq script: a build directory under .gradle is left alone before the first build" ||
  bad "pq script: a build directory under .gradle is left alone before the first build" "removed"

# statusz
runpq pq_classic STATUSZ_BODY='{"tls_key_exchange":"classical"}'
[ "$RC" = 1 ] && errs pq_classic | grep -q '::error::' && [ ! -s "$S/pq_classic/openssl.log" ] && nores pq_classic &&
  ok "pq script: a statusz that does not say post-quantum only exits 1 with ::error:: and tries no handshake" ||
  bad "pq script: a statusz that does not say post-quantum only exits 1 with ::error::" "exit $RC"
runpq pq_nobody STATUSZ_BODY=''
[ "$RC" = 1 ] && errs pq_nobody | grep -q '::error::' && nores pq_nobody &&
  ok "pq script: an empty statusz body exits 1 with ::error::" || bad "pq script: an empty statusz body exits 1 with ::error::" "exit $RC"

for v in 'nested:{"previous":{"tls_key_exchange":"post-quantum key exchange only"}}' \
  'other_top:{"tls_key_exchange":"default","previous":{"tls_key_exchange":"post-quantum key exchange only"}}' \
  'not_json:error: "tls_key_exchange":"post-quantum key exchange only"' \
  'cut_off:{"tls_key_exchange":"post-quantum key exchange only",'; do
  n=pq_${v%%:*}
  runpq "$n" "STATUSZ_BODY=${v#*:}"
  [ "$RC" = 1 ] && errs "$n" | grep -q '::error::' && [ ! -s "$S/$n/openssl.log" ] && nores "$n" &&
    ok "pq script: statusz ${v%%:*} exits 1 with ::error::, no handshake, no result" ||
    bad "pq script: statusz ${v%%:*} exits 1 with ::error::" "exit $RC"
done
runpq pq_indented STATUSZ_BODY=$'{\n  "previous": {"tls_key_exchange": "default"},\n  "tls_key_exchange": "post-quantum key exchange only"\n}'
[ "$RC" = 0 ] && [ -s "$S/pq_indented/gh-out" ] && ok "pq script: an indented statusz with the top-level field passes" ||
  bad "pq script: an indented statusz with the top-level field passes" "exit $RC"

# the refusal: the verdict is the output, never s_client's exit status
runpq pq_est S_CLIENT=established
[ "$RC" = 1 ] && errs pq_est | grep -q '::error::' && nores pq_est &&
  ok "pq script: a handshake that prints CONNECTION ESTABLISHED exits 1 with ::error::, no result" ||
  bad "pq script: a handshake that prints CONNECTION ESTABLISHED exits 1 with ::error::" "exit $RC"
runpq pq_est1 S_CLIENT=established S_CLIENT_RC=1
[ "$RC" = 1 ] && errs pq_est1 | grep -q '::error::' && nores pq_est1 &&
  ok "pq script: an established handshake is a failure even when s_client exits 1" || bad "pq script: established handshake with exit 1 is a failure" "exit $RC"
runpq pq_ref0 S_CLIENT=refused S_CLIENT_RC=0
[ "$RC" = 0 ] && [ -s "$S/pq_ref0/gh-out" ] &&
  ok "pq script: a refused handshake passes even when s_client exits 0" || bad "pq script: a refused handshake passes even when s_client exits 0" "exit $RC"

runpq pq_ref32 S_CLIENT=refused32
[ "$RC" = 0 ] && [ -s "$S/pq_ref32/gh-out" ] && ok "pq script: the newer openssl wording of the handshake failure alert is a refusal" ||
  bad "pq script: the newer openssl wording of the handshake failure alert is a refusal" "exit $RC"
for m in noserver otheralert silent; do
  runpq "pq_$m" "S_CLIENT=$m"
  [ "$RC" = 1 ] && errs "pq_$m" | grep -q '::error::' && nores "pq_$m" &&
    ok "pq script: s_client $m is no refusal: exit 1 with ::error::, no result" ||
    bad "pq script: s_client $m is no refusal: exit 1 with ::error::" "exit $RC"
done

# a result line is appended, never replacing what the file holds
runpq pq_append
echo 'earlier=1' >"$S/pq_append/gh-out"
(cd "$S/pq_append/tree" && env JAVA_HOME="$S/pq_append/jdk" PQ_TLS_DIR="$S/pq_append/tls" GITHUB_OUTPUT="$S/pq_append/gh-out" TMPDIR="$S/pq_append/tmp" CASE="$S/pq_append" PATH="$S/hostbin:$PATH" bash bin/acceptance-gradle-pq.sh >/dev/null 2>&1 </dev/null) || true
[ "$(cat "$S/pq_append/gh-out")" = 'earlier=1
results=[{"ac":"REQ-TLS-002-AC7","result":"pass"}]' ] && ok "pq script: the results line is appended to GITHUB_OUTPUT" ||
  bad "pq script: the results line is appended to GITHUB_OUTPUT" "$(cat "$S/pq_append/gh-out")"

############################ a read-only cacerts, a keytool failure that shows, the trap ############################
# a keytool that, like the real one, cannot save a keystore its user may not write: it looks at the mode bits, because
# root passes -w on anything. FAIL_KEYTOOL=silent exits 1 with no message; FAIL_KEYTOOL=loud prints an error on stdout and exits 1.
strict_keytool() { # SAMPLE_DIR: the case's jdk is two levels up from the tree's bench/gradle-sample
  local j="$1/../../../jdk"
  cat >"$j/bin/keytool" <<'SH'
#!/usr/bin/env bash
ks=""; prev=""; for a in "$@"; do [ "$prev" = -keystore ] && ks=$a; prev=$a; done
echo "keytool|$*|ks=$ks|content=$(head -c 12 "$ks" 2>/dev/null)" >>"$CASE/calls"
[ "${FAIL_KEYTOOL:-}" = silent ] && exit 1
if [ "${FAIL_KEYTOOL:-}" = loud ]; then echo "keytool error: java.io.IOException: boom for the test"; exit 1; fi
if [ -n "$ks" ] && [ -e "$ks" ] && [ "$(( 8#$(stat -c %a "$ks") & 128 ))" = 0 ]; then
  echo "keytool error: java.io.FileNotFoundException: $ks (Permission denied)"; exit 1
fi
SH
  chmod +x "$j/bin/keytool"
}
readonly_cacerts() { strict_keytool "$1"; chmod 0444 "$1/../../../jdk/lib/security/cacerts"; }

PRE=readonly_cacerts runpq pq_ro
[ "$RC" = 0 ] && [ -s "$S/pq_ro/gh-out" ] &&
  ok "pq script: a read-only (0444) cacerts still gives a trust store keytool can write, the run exits 0" ||
  bad "pq script: a read-only (0444) cacerts still gives a trust store keytool can write, the run exits 0" "exit $RC: $(errs pq_ro | tail -3 | tr '\n' ' ')"

PRE=strict_keytool runpq pq_loud FAIL_KEYTOOL=loud
[ "$RC" != 0 ] && errs pq_loud | grep -q 'keytool error: java.io.IOException: boom for the test' &&
  ok "pq script: a keytool error line on stdout reaches the output (stdout and stderr together)" ||
  bad "pq script: a keytool error line on stdout reaches the output (stdout and stderr together)" "exit $RC: $(errs pq_loud | tail -3 | tr '\n' ' ')"

PRE=strict_keytool runpq pq_trap FAIL_KEYTOOL=silent
kline=$(grep -n 'bin/keytool' "$root/bin/acceptance-gradle-pq.sh" | head -1 | cut -d: -f1)
ln=$(grep '^::error::' "$S/pq_trap/err" | grep 'acceptance-gradle-pq\.sh' | grep -E "(^|[^0-9])$kline([^0-9]|\$)" | grep 'keytool' | head -1 || true)
[ "$RC" != 0 ] && [ -n "$ln" ] &&
  ok "pq script: a silent keytool failure gives an ::error:: line with the script name, line $kline and the command text" ||
  bad "pq script: a silent keytool failure gives an ::error:: line with the script name, line $kline and the command text" "exit $RC: $(cat "$S/pq_trap/err" | tail -3 | tr '\n' '|')"
exit $((fails > 0))
