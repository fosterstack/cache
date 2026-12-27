#!/usr/bin/env bash
# proves: REQ-PROMOTE-001-AC10, REQ-TLS-002-AC7
# bin/check-acceptance.sh with stand-ins in a scratch tree: fake docker, python3 (check-bind), layout-archive, serve and
# suite scripts that log their JAVA_HOME, first PATH entry, arguments and order into one calls file. Nothing real runs.
# Rules: the suites run on the Java named by JAVA_HOME_25_X64 (exit 1 naming it, before docker, when unset or empty;
# usage errors stay exit 2 and come first); the gradle suite also starts the pq server and runs the pq script, and
# needs exactly two result lines; the android suite starts no pq server.
set -euo pipefail
root=${ACC_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
S=$(mktemp -d -t cache5-javatest.XXXXXX)
trap '[ -d "$S" ] && rm -rf -- "$S"' EXIT
fails=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1 -- $2"; fails=$((fails + 1)); }
ID=sha256:$(printf 'a%.0s' $(seq 1 64))
mkdir -p "$S/hostbin"
cat >"$S/hostbin/docker" <<'SH'
#!/usr/bin/env bash
echo "docker $*" >>"$CASE/docker.log"
case "$1" in
  load) echo "Loaded image: fscache:production" ;;
  image) echo "$FAKE_ID" ;;
esac
SH
cat >"$S/hostbin/python3" <<'SH'
#!/usr/bin/env bash
echo "python3 $*" >>"$CASE/docker.log"
SH
printf '%s\n' '#!/usr/bin/env bash' '[ "$*" = --print-architecture ] || exit 2' 'echo "${FAKE_ARCH:-amd64}"' >"$S/hostbin/dpkg"
cat >"$S/hostbin/java" <<'SH'
#!/usr/bin/env bash
echo "path-java"
SH
chmod +x "$S/hostbin/"*

# stand-in scripts of the tree: each logs "NAME JAVA_HOME=.. PATH1=.. ARGS" to the calls file
stub() { # name, extra body
  cat >"$2/bin/$1" <<SH
#!/usr/bin/env bash
echo "$1 \$* JAVA_HOME=\${JAVA_HOME:-} PATH1=\${PATH%%:*} IMAGE_REF=\${IMAGE_REF:-} PQ_TLS_DIR=\${PQ_TLS_DIR:-}" >>"\$CASE/calls"
$3
SH
  chmod +x "$2/bin/$1"
}

# runcase NAME ARGS... (env of the case is set by the caller through exported variables)
runcase() {
  local n=$1; shift
  export CASE="$S/$n" FAKE_ID=$ID; local t="$CASE/tree"
  mkdir -p "$t/bin" "$CASE/tmp" "$CASE/imgs" "$CASE/android"
  : >"$CASE/calls"; : >"$CASE/docker.log"
  cp "$root/bin/check-acceptance.sh" "$t/bin/"
  echo "{\"image-production\":\"$ID\"}" >"$CASE/digests.json"
  stub layout-archive.sh "$t" ': > "$3"'
  stub acceptance-serve.sh "$t" ''
  stub acceptance-gradle.sh "$t" ''
  stub acceptance-gradle-capped.sh "$t" 'echo "results=[{\"ac\":\"REQ-EVICT-002-AC3\",\"result\":\"pass\"}]" >>"$GITHUB_OUTPUT"'
  stub acceptance-gradle-pq.sh "$t" '
echo "pq-output-bytes=$(wc -c <"$GITHUB_OUTPUT") dir=$([ -d "${PQ_TLS_DIR:-}" ] && echo yes || echo no)" >>"$CASE/calls"
[ -z "${PQ_FAIL:-}" ] || exit 1
[ -n "${PQ_NORESULT:-}" ] || echo "results=[{\"ac\":\"REQ-TLS-002-AC7\",\"result\":\"${PQ_RESULT:-pass}\"}]" >>"$GITHUB_OUTPUT"'
  stub acceptance-egress.sh "$t" 'echo "results=[{\"ac\":\"X\",\"result\":\"pass\"}]" >>"$GITHUB_OUTPUT"'
  RC=0
  (cd "$t" && env TMPDIR="$CASE/tmp" ANDROID_HOME="$CASE/android" PATH="$S/hostbin:$PATH" bash bin/check-acceptance.sh "$@" \
    >"$CASE/out" 2>"$CASE/err") || RC=$?
}
args() { echo "$1 --digests $S/$2/digests.json --images $S/$2/imgs"; }
SUITES="^acceptance-(gradle|gradle-capped|gradle-pq|egress)\\.sh "
J25=$S/j25 J21=$S/j21 JOTH=$S/jother

# R1: Java 25 named outright, whatever else is set
for s in gradle android egress; do
  export JAVA_HOME_25_X64=$J25 JAVA_HOME_21_X64=$J21 JAVA_HOME=$JOTH
  runcase "j25_$s" $(args $s "j25_$s")
  scripts=$(grep -E "$SUITES" "$S/j25_$s/calls" || true)
  n=$(grep -c "JAVA_HOME=$J25 PATH1=$J25/bin " <<<"$scripts" || true); total=$(grep -c '' <<<"$scripts" || true)
  if [ "$RC" = 0 ] && [ "$n" -ge 1 ] && [ "$n" = "$total" ]; then
    ok "$s: every suite script runs with JAVA_HOME=JAVA_HOME_25_X64 and its bin first on PATH ($n scripts)"
  else bad "$s: every suite script runs with JAVA_HOME=JAVA_HOME_25_X64 and its bin first on PATH" "exit $RC, $n of $total: $(head -3 <<<"$scripts" | tr '\n' '|')"; fi
done
export JAVA_HOME_25_X64=$J25; unset JAVA_HOME_21_X64; unset JAVA_HOME
runcase j25_only $(args gradle j25_only)
[ "$RC" = 0 ] && grep -q "^acceptance-gradle.sh .*JAVA_HOME=$J25 " "$S/j25_only/calls" &&
  ok "gradle: with JAVA_HOME and JAVA_HOME_21_X64 unset, Java 25 is still used and the suite passes" ||
  bad "gradle: with JAVA_HOME and JAVA_HOME_21_X64 unset, Java 25 is still used" "exit $RC: $(tail -2 "$S/j25_only/err" | tr '\n' ' ')"

for mode in unset empty only21; do
  unset JAVA_HOME_25_X64 JAVA_HOME_21_X64; export JAVA_HOME=$JOTH
  [ "$mode" = empty ] && export JAVA_HOME_25_X64=
  [ "$mode" = only21 ] && export JAVA_HOME_21_X64=$J21
  runcase "no25_$mode" $(args gradle "no25_$mode")
  if [ "$RC" = 1 ] && grep -q JAVA_HOME_25_X64 "$S/no25_$mode/err" && [ ! -s "$S/no25_$mode/docker.log" ] &&
     ! grep -qE "$SUITES" "$S/no25_$mode/calls"; then
    ok "JAVA_HOME_25_X64 $mode: exit 1 naming JAVA_HOME_25_X64, docker never called, no suite script run"
  else bad "JAVA_HOME_25_X64 $mode: exit 1 naming JAVA_HOME_25_X64, before docker and any suite" "exit $RC; err: $(tail -2 "$S/no25_$mode/err" | tr '\n' ' '); docker: $(head -1 "$S/no25_$mode/docker.log")"; fi
done

# usage errors stay exit 2 and come before the Java check (Java 25 unset throughout)
unset JAVA_HOME_25_X64 JAVA_HOME_21_X64 JAVA_HOME
check_usage() { # label, expected-text-or-empty, args...
  local l=$1 w=$2; shift 2
  runcase "usage_$l" "$@"
  if [ "$RC" = 2 ] && { [ -z "$w" ] || grep -qi "$w" "$S/usage_$l/err"; } && ! grep -q JAVA_HOME_25_X64 "$S/usage_$l/err"; then
    ok "usage error ($l) with Java 25 unset: exit 2, not the Java message"
  else bad "usage error ($l) with Java 25 unset: exit 2, not the Java message" "exit $RC: $(tail -1 "$S/usage_$l/err")"; fi
}
check_usage nosuite ""
check_usage unknown "unknown suite" nosuch --digests x --images y
check_usage noargs "" gradle
check_usage nodigests "" gradle --images "$S"
check_usage noimages "" gradle --digests x --images "$S/does-not-exist"

# R3: the gradle suite's pq step
export JAVA_HOME_25_X64=$J25
runcase pq_ok $(args gradle pq_ok)
c=$S/pq_ok/calls
got=$(grep -E '^acceptance-' "$c" | grep -v 'gradle stop' | sed -E 's/ JAVA_HOME=.*//' | tr '\n' ',')
exp="acceptance-serve.sh gradle main,acceptance-gradle.sh ,acceptance-serve.sh gradle capped,acceptance-gradle-capped.sh ,acceptance-serve.sh gradle pq,acceptance-gradle-pq.sh ,"
[ "$RC" = 0 ] && [ "$got" = "$exp" ] && ok "gradle: serve main, suite, serve capped, capped, serve pq, pq script, in that order, exit 0" ||
  bad "gradle: serve main, suite, serve capped, capped, serve pq, pq script, in that order, exit 0" "exit $RC; got $got; err: $(tail -1 "$S/pq_ok/err")"
grep -q "^acceptance-serve.sh gradle pq .*IMAGE_REF=$ID " "$c" && ok "gradle pq: the server is started with IMAGE_REF=<the image id>" ||
  bad "gradle pq: the server is started with IMAGE_REF=<the image id>" "$(grep 'gradle pq' "$c" | head -1)"
dir=$(sed -n 's/^acceptance-serve.sh gradle pq .*PQ_TLS_DIR=\(.*\)$/\1/p' "$c" | head -1)
pdir=$(sed -n 's/^acceptance-gradle-pq.sh .*PQ_TLS_DIR=\(.*\)$/\1/p' "$c" | head -1)
[ -n "$dir" ] && [[ "$dir" == "$S/pq_ok/tmp/"* ]] && [ "$dir" = "$pdir" ] &&
  ok "gradle pq: PQ_TLS_DIR names one scratch directory inside the wrapper's own temp directory, given to the server and the script" ||
  bad "gradle pq: PQ_TLS_DIR names one scratch directory inside the wrapper's own temp directory, given to both" "serve: '$dir' script: '$pdir'"
grep -q 'dir=yes' "$c" && grep -q 'pq-output-bytes=0 ' "$c" &&
  ok "gradle pq: the directory exists and GITHUB_OUTPUT is a fresh, empty file when the pq script starts" ||
  bad "gradle pq: the directory exists and GITHUB_OUTPUT is a fresh, empty file" "$(grep pq-output "$c")"

PQ_NORESULT=1 runcase pq_noresult $(args gradle pq_noresult)
[ "$RC" = 1 ] && grep -q 'pq-output' "$S/pq_noresult/calls" &&
  ok "gradle: a pq script that reports no result line fails the suite (two result lines are needed)" ||
  bad "gradle: a pq script that reports no result line fails the suite" "exit $RC"
PQ_RESULT=fail runcase pq_failresult $(args gradle pq_failresult)
[ "$RC" = 1 ] && ok "gradle: a pq result line that is not a pass fails the suite" || bad "gradle: a pq result line that is not a pass fails the suite" "exit $RC"
PQ_FAIL=1 runcase pq_fail $(args gradle pq_fail)
[ "$RC" = 1 ] && grep -q 'gradle-pq' "$S/pq_fail/err" &&
  ok "gradle: a failing pq script fails the suite with a message naming the gradle-pq script" ||
  bad "gradle: a failing pq script fails the suite with a message naming gradle-pq" "exit $RC: $(tail -1 "$S/pq_fail/err")"
runcase pq_android $(args android pq_android)
[ "$RC" = 0 ] && ! grep -q 'gradle pq' "$S/pq_android/calls" && ! grep -q '^acceptance-gradle-pq.sh' "$S/pq_android/calls" &&
  ok "android: starts no pq server and runs no pq script" || bad "android: starts no pq server and runs no pq script" "exit $RC: $(grep pq "$S/pq_android/calls")"
for a in amd64 arm64; do
  FAKE_ARCH=$a runcase "arch_$a" $(args gradle "arch_$a")
  [ "$RC" = 0 ] && grep -q "^layout-archive.sh [^ ]*/imgs/production $a " "$S/arch_$a/calls" &&
    ok "the image is archived for the architecture dpkg --print-architecture names ($a)" ||
    bad "the image is archived for the architecture dpkg --print-architecture names ($a)" "exit $RC: $(grep '^layout-archive' "$S/arch_$a/calls")"
done
exit $((fails > 0))
