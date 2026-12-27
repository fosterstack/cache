#!/usr/bin/env bash
# proves: REQ-ANDROID-001-AC1, REQ-ANDROID-001-AC2, REQ-ANDROID-001-AC5, REQ-ANDROID-001-AC6, REQ-GRADLE-001-AC1, REQ-GRADLE-001-AC2
# bin/acceptance-gradle.sh and bin/check-acceptance.sh with stand-ins: a fake gradlew (logs where and how it was called,
# prints the expected tasks' cache keys cold and FROM-CACHE lines warm), a fake curl (HEAD answers 200; /metrics reports
# the hits this case sets), and a scratch tree whose /tmp paths (not the */build/tmp/ glob) are redirected into it.
set -euo pipefail
root=${ACC_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}   # ACC_ROOT: another tree, to try the stand-ins on a candidate
S=$(mktemp -d -t cache4-acctest.XXXXXX)
trap '[ -d "$S" ] && rm -rf -- "$S"' EXIT
fails=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1 -- $2"; fails=$((fails + 1)); }
mkdir -p "$S/hostbin"
cat >"$S/hostbin/curl" <<'SH'
#!/usr/bin/env bash
for a in "$@"; do [ "$a" = -I ] && { printf 200; exit 0; }; done
phase=$(cat "$CASE/phase")
if [ "$phase" = cold ]; then h=$COLD_HITS; else h=$WARM_HITS; fi
fail="" out="" w="" prev="" code=200 rc=0 kind=""
for a in "$@"; do
  case "$prev" in -o|--output|-[!-]*o) out=$a ;; -w|--write-out|-[!-]*w) w=$a ;; esac
  case "$a" in --fail) fail=1 ;; --fail-with-body) fail=body ;; --*) ;; -*f*) fail=1 ;; esac
  prev=$a
done
case "${METRICS_BAD:-}" in "$phase":*|both:*) kind=${METRICS_BAD#*:} ;; esac
case "$kind" in
  refused) exit 7 ;;
  partial) rc=18 ;;
  status) code=503; [ -z "$fail" ] || rc=22; [ "$fail" != 1 ] || exit 22 ;;
esac
body() {
  [ "$kind" = nohits ] || printf 'fscache_cache_hits_total %s\n' "$h"
  printf 'fscache_http_requests_total{method="GET",status="200"} 3\n'
  [ "$kind" = noput ] || printf 'fscache_http_requests_total{method="PUT",status="201"} 7\n'
}
if [ -n "$out" ]; then body >"$out"; else body; fi
[ -z "$w" ] || printf "${w//'%{http_code}'/$code}"
exit $rc
SH
cat >"$S/hostbin/gradlew" <<'SH'
#!/usr/bin/env bash
echo "$PWD|$0|$*" >>"$CASE/gradle.log"
dir=.; while [ $# -gt 0 ]; do [ "$1" = -p ] && dir=$2; [ "$1" = --info ] && cold=1; shift; done
i=0; sfx=""; [ "${cold:-}" = 1 ] || sfx=$WARM_SUFFIX
for c in $CLASS_DIRS; do [ -n "$c" ] || continue; mkdir -p "$dir/$c"; echo "bytes$sfx" >"$dir/$c/A.class"; done
if [ "${cold:-}" = 1 ]; then mode=${FAIL_COLD:-}; else mode=${FAIL_WARM:-}; fi
if [ "$mode" = block ]; then
  echo "> Task :core:compileJava"
  printf 'FAILURE: Build failed with an exception.\n\n* What went wrong:\nDependency verification failed for configuration %s\n\n* Try:\n> Run with --stacktrace\n\nBUILD FAILED in 18s\n' "':classpath'"
  exit 1
elif [ "$mode" = plain ]; then
  for n in $(seq 1 40); do echo "line $n"; done
  exit 1
fi
if [ "${cold:-}" = 1 ]; then
  echo cold >"$CASE/phase"
  while read -r t; do
    i=$((i + 1)); echo "Build cache key for task '$t' is key$i"
    if [ "$i" -le "$COLD_FC" ]; then echo "> Task $t FROM-CACHE"; else echo "> Task $t"; fi
  done <"$dir/expected-from-cache.txt"
else
  echo warm >"$CASE/phase"
  [ -z "${WARM_STDERR:-}" ] || echo "$WARM_STDERR" >&2
  while read -r t; do echo "> Task $t FROM-CACHE"; done <"$dir/expected-from-cache.txt"
fi
echo "BUILD SUCCESSFUL"
SH
chmod +x "$S/hostbin/"*

# runcase NAME COLD_HITS COLD_FC [VAR=VALUE...]: the suite script in a scratch tree, /tmp redirected, fake wrapper
runcase() {
  local n=$1; export COLD_HITS=$2 COLD_FC=$3 WARM_HITS=1000 WARM_SUFFIX= CLASS_DIRS=m/build/classes/java/main; shift 3
  export CASE="$S/$n"; local t="$CASE/tree"
  mkdir -p "$t/bin" "$t/.github/policy" "$t/bench/gradle-sample/gradle/wrapper" "$t/bench/android-sample" "$CASE/tmp"
  sed -E "s#(^|[ \"'>=(])/tmp/#\1$CASE/tmp/#g" "$root/bin/acceptance-gradle.sh" >"$t/bin/acceptance-gradle.sh"
  sed -E "s#(^|[ \"'>=(])/tmp/#\1$CASE/tmp/#g" "$root/bin/acceptance-err-trap.sh" >"$t/bin/acceptance-err-trap.sh"
  cp "$root/.github/policy/gradle-wrapper-jar-sha256.txt" "$t/.github/policy/"
  cp "$root/bench/gradle-sample/gradle/wrapper/gradle-wrapper.jar" "$t/bench/gradle-sample/gradle/wrapper/"
  printf ':core:compileJava\n:module-a:compileJava\n:module-b:compileJava\n' >"$t/bench/gradle-sample/expected-from-cache.txt"
  printf ':app:compileDebugKotlin\n:lib:compileDebugKotlin\n' >"$t/bench/android-sample/expected-from-cache.txt"
  cp "$S/hostbin/gradlew" "$t/bench/gradle-sample/gradlew"; : >"$CASE/gradle.log"; echo none >"$CASE/phase"
  RC=0
  (cd "$t" && env "$@" PATH="$S/hostbin:$PATH" bash bin/acceptance-gradle.sh >"$CASE/out" 2>"$CASE/err") || RC=$?
}
# calls N: the Nth gradlew call as "cwd|argv" (cwd made relative to the tree), argv as a list
call() { sed -n "${2}p" "$S/$1/gradle.log" | sed "s#$S/$1/tree#.#; s#|[^|]*|# #"; }

runcase android 0 0 SAMPLE=bench/android-sample TASK=assembleDebug
[ "$RC" = 0 ] && ok "android: both builds ran and every check passed" ||
  bad "android: both builds ran and every check passed" "exit $RC: $(tail -2 "$S/android/err" | tr '\n' ' ')"
for n in 1 2; do
  c=$(call android $n)
  if [[ "$c" == ". -p bench/android-sample assembleDebug --build-cache -PcacheUrl=http://localhost:18095/ "* ]] \
     && [ "$(awk -F'|' 'NR=='"$n"'{print $2}' "$S/android/gradle.log")" = "bench/gradle-sample/gradlew" ]; then
    ok "android: build $n runs bench/gradle-sample/gradlew from the root with -p bench/android-sample assembleDebug"
  else bad "android: build $n runs the Gradle sample's wrapper with -p bench/android-sample assembleDebug" "got: $c"; fi
done
[ "$(cat "$S/android/tmp/actual-from-cache.txt" 2>/dev/null)" = ":app:compileDebugKotlin
:lib:compileDebugKotlin" ] &&
  ok "android: the expected list read is the Android sample's" ||
  bad "android: the expected list read is the Android sample's" "actual list: $(cat "$S/android/tmp/actual-from-cache.txt" 2>/dev/null | tr '\n' ' ')"

runcase default 0 0
c1=$(call default 1); c2=$(call default 2)
if [ "$RC" = 0 ] && [[ "$c1" == ". -p bench/gradle-sample build --build-cache -PcacheUrl=http://localhost:18095/ "* ]] &&
   [[ "$c2" == ". -p bench/gradle-sample build --build-cache -PcacheUrl=http://localhost:18095/ "* ]]; then
  ok "default: SAMPLE and TASK unset build -p bench/gradle-sample build, from the root"
else bad "default: SAMPLE and TASK unset build -p bench/gradle-sample build, from the root" "exit $RC; build 1: $c1"; fi
grep -q -- "--info" <<<"$c1" && ! grep -q -- "--info" <<<"$c2" && ok "default: only the cold build has --info" ||
  bad "default: only the cold build has --info" "$c1 / $c2"

AND=SAMPLE=bench/android-sample
runcase cold_eq 2 2 $AND
[ "$RC" = 0 ] && ok "cold check, Android sample: 2 hits for 2 FROM-CACHE lines passes" ||
  bad "cold check, Android sample: 2 hits for 2 FROM-CACHE lines passes" "exit $RC: $(grep '::error::' "$S/cold_eq/err" | head -1)"
runcase cold_more 3 2 $AND
[ "$RC" != 0 ] && grep -q '::error::' "$S/cold_more/err" && [ "$(grep -c '' "$S/cold_more/gradle.log")" = 1 ] &&
  ok "cold check, Android sample: one hit more than the FROM-CACHE lines fails with ::error:: before the warm build" ||
  bad "cold check, Android sample: one hit more fails with ::error:: before the warm build" "exit $RC"
runcase cold_less 1 2 $AND
[ "$RC" != 0 ] && grep -q '::error::' "$S/cold_less/err" && ok "cold check, Android sample: one hit fewer fails with ::error::" ||
  bad "cold check, Android sample: one hit fewer fails with ::error::" "exit $RC"
for v in unset SAMPLE=bench/gradle-sample; do
  runcase "g_hit_$v" 1 1 $([ "$v" = unset ] || echo "$v")
  [ "$RC" != 0 ] && grep -q '::error::' "$S/g_hit_$v/err" && [ "$(grep -c '' "$S/g_hit_$v/gradle.log")" = 1 ] &&
    ok "cold check, Gradle sample ($v): a hit fails with ::error:: before the warm build even when the output has a FROM-CACHE line" ||
    bad "cold check, Gradle sample ($v): a hit fails with ::error:: before the warm build" "exit $RC"
done
runcase g_zero 0 1
[ "$RC" = 0 ] && ok "cold check, Gradle sample: zero hits passes whatever the output says" ||
  bad "cold check, Gradle sample: zero hits passes whatever the output says" "exit $RC: $(grep '::error::' "$S/g_zero/err" | head -1)"

# warm check: its own hits (counter after warm minus after cold) must reach the expected list's length (2 tasks here)
runcase warm_short 2 2 $AND WARM_HITS=3
[ "$RC" != 0 ] && grep -q '::error::' "$S/warm_short/err" && [ "$(grep -c '' "$S/warm_short/gradle.log")" = 2 ] &&
  ok "warm check: cold hits 2, cumulative 2 + N - 1 fails with ::error:: after the warm build" ||
  bad "warm check: cold hits 2, cumulative 2 + N - 1 fails with ::error:: after the warm build" "exit $RC, calls $(grep -c '' "$S/warm_short/gradle.log")"
runcase warm_ok 2 2 $AND WARM_HITS=4
[ "$RC" = 0 ] && ok "warm check: cold hits 2, cumulative 2 + N passes" ||
  bad "warm check: cold hits 2, cumulative 2 + N passes" "exit $RC: $(grep '::error::' "$S/warm_ok/err" | head -1)"

# compiled classes: all four directory kinds are compared, and comparing nothing fails
bik=app/build/intermediates/built_in_kotlinc/debug/compileDebugKotlin/classes
runcase bik_same 0 0 $AND CLASS_DIRS=$bik
[ "$RC" = 0 ] && ok "classes: identical files under built_in_kotlinc pass" ||
  bad "classes: identical files under built_in_kotlinc pass" "exit $RC: $(grep '::error::' "$S/bik_same/err" | head -1)"
for d in $bik app/build/intermediates/javac/debug/classes app/build/tmp/kotlin-classes/debug; do
  runcase "diff_${d//\//_}" 0 0 $AND CLASS_DIRS=$d WARM_SUFFIX=X
  [ "$RC" != 0 ] && grep -q '::error::' "$S/diff_${d//\//_}/err" && [ "$(grep -c '' "$S/diff_${d//\//_}/gradle.log")" = 2 ] &&
    ok "classes: a changed byte under ${d#app/build/} fails with ::error:: after the warm build" ||
    bad "classes: a changed byte under ${d#app/build/} fails with ::error:: after the warm build" "exit $RC"
done
runcase none 0 0 $AND CLASS_DIRS=
[ "$RC" != 0 ] && grep -q '::error::' "$S/none/err" &&
  ok "classes: a sample with no class file after the cold build fails with ::error::" ||
  bad "classes: a sample with no class file after the cold build fails with ::error::" "exit $RC"

# a failed Gradle build says why on stderr: the FAILURE: block through "* Try:", else the last 30 lines; no later call
runcase cold_fail 0 0 FAIL_COLD=block
[ "$RC" != 0 ] && grep -q 'What went wrong' "$S/cold_fail/err" && grep -q 'Dependency verification failed' "$S/cold_fail/err" &&
  [ "$(grep -c '' "$S/cold_fail/gradle.log")" = 1 ] &&
  ok "failed build: a cold build with a FAILURE: block exits non-zero, prints the block on stderr, runs no warm build" ||
  bad "failed build: a cold build with a FAILURE: block exits non-zero, prints the block on stderr, runs no warm build" "exit $RC, calls $(grep -c '' "$S/cold_fail/gradle.log")"
runcase cold_tail 0 0 FAIL_COLD=plain
[ "$RC" != 0 ] && grep -qx 'line 40' "$S/cold_tail/err" && grep -qx 'line 11' "$S/cold_tail/err" && ! grep -qx 'line 10' "$S/cold_tail/err" &&
  [ "$(grep -c '' "$S/cold_tail/gradle.log")" = 1 ] &&
  ok "failed build: a cold build with no FAILURE: line prints its last 30 lines on stderr" ||
  bad "failed build: a cold build with no FAILURE: line prints its last 30 lines on stderr" "exit $RC"
runcase warm_fail 0 0 FAIL_WARM=block
[ "$RC" != 0 ] && grep -q 'What went wrong' "$S/warm_fail/err" && grep -q 'Dependency verification failed' "$S/warm_fail/err" &&
  [ "$(grep -c '' "$S/warm_fail/gradle.log")" = 2 ] &&
  ok "failed build: a warm build with a FAILURE: block exits non-zero and prints the block on stderr" ||
  bad "failed build: a warm build with a FAILURE: block exits non-zero and prints the block on stderr" "exit $RC, calls $(grep -c '' "$S/warm_fail/gradle.log")"
[ "$RC" != 0 ] && ! grep -q 'Run with --stacktrace' "$S/cold_fail/err" && ! grep -q 'BUILD FAILED' "$S/cold_fail/err" &&
  ok "failed build: the printed block ends at the * Try: line" ||
  bad "failed build: the printed block ends at the * Try: line" "stderr: $(tr '\n' '|' <"$S/cold_fail/err")"
runcase warm_tail 0 0 FAIL_WARM=plain
[ "$RC" != 0 ] && grep -qx 'line 40' "$S/warm_tail/err" && ! grep -qx 'line 10' "$S/warm_tail/err" && [ "$(grep -c '' "$S/warm_tail/gradle.log")" = 2 ] &&
  ok "failed build: a warm build with no FAILURE: line prints its last 30 lines on stderr" ||
  bad "failed build: a warm build with no FAILURE: line prints its last 30 lines on stderr" "exit $RC"
runcase pass_quiet 0 0
[ "$RC" = 0 ] && ! grep -q 'What went wrong' "$S/pass_quiet/err" &&
  ok "failed build: a passing run prints no failure text" ||
  bad "failed build: a passing run prints no failure text" "exit $RC"

for p in cold warm; do
  for k in status partial refused; do
    runcase "m_${p}_$k" 0 0 METRICS_BAD=$p:$k
    [ "$RC" != 0 ] && grep -q '::error::' "$S/m_${p}_$k/err" &&
      ok "metrics: a failed $p read (curl $k) fails with ::error::" ||
      bad "metrics: a failed $p read (curl $k) fails with ::error::" "exit $RC"
  done
done
for v in cold:noput warm:noput both:noput cold:nohits; do
  runcase "m_${v/:/_}" 0 0 METRICS_BAD=$v
  [ "$RC" != 0 ] && grep -q '::error::' "$S/m_${v/:/_}/err" &&
    ok "metrics: a missing counter ($v) fails with ::error::, never read as zero" ||
    bad "metrics: a missing counter ($v) fails with ::error::, never read as zero" "exit $RC"
done

for op in load store; do
  runcase "warm_stderr_$op" 0 0 "WARM_STDERR=Could not $op entry 0f3a9c from remote build cache: Connection refused"
  [ "$RC" != 0 ] && grep -q '::error::' "$S/warm_stderr_$op/err" && [ "$(grep -c '' "$S/warm_stderr_$op/gradle.log")" = 2 ] &&
    ok "warm log: 'Could not $op entry' on the warm build's stderr fails with ::error::" ||
    bad "warm log: 'Could not $op entry' on the warm build's stderr fails with ::error::" "exit $RC"
done

cd "$root"
rc=0; err=$(bash bin/check-acceptance.sh android 2>&1 >/dev/null) || rc=$?
if [ "$rc" = 2 ] && ! grep -qi "unknown suite" <<<"$err"; then ok "check-acceptance android alone is a usage error (exit 2), not an unknown suite"
else bad "check-acceptance android alone is a usage error (exit 2), not an unknown suite" "exit $rc: $err"; fi
rc=0; err=$(bash bin/check-acceptance.sh nosuch 2>&1 >/dev/null) || rc=$?
[ "$rc" = 2 ] && grep -qi "unknown suite" <<<"$err" && ok "check-acceptance nosuch: unknown suite, exit 2" ||
  bad "check-acceptance nosuch: unknown suite, exit 2" "exit $rc: $err"
exit $((fails > 0))
