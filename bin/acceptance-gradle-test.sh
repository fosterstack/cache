#!/usr/bin/env bash
# proves: REQ-ANDROID-001-AC1, REQ-ANDROID-001-AC2, REQ-ANDROID-001-AC5, REQ-ANDROID-001-AC6
# proves: REQ-GRADLE-001-AC1, REQ-GRADLE-001-AC2
# bin/acceptance-gradle.sh and bin/check-acceptance.sh with stand-ins: a fake gradlew (logs where and how it was called,
# prints the expected tasks' cache keys cold and FROM-CACHE lines warm), a fake curl (HEAD answers 200; /metrics reports
# the hits this case sets), and a scratch tree holding byte-for-byte copies of the scripts, its SCRATCH in the case.
set -euo pipefail
root=${ACC_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
work=$(mktemp -d -t cache4-acctest.XXXXXX)
trap '[ -d "$work" ] && rm -rf -- "$work"' EXIT
fails=0
CASE=""
check() {
  local description=$1
  shift
  if "$@"; then echo "ok: $description"; return; fi
  echo "FAIL: $description"
  fails=$((fails + 1))
  [ -z "$CASE" ] || tail -n 3 "$CASE/err"
}
not() { ! "$@"; }
mkdir -p "$work/hostbin"
cat >"$work/hostbin/curl" <<'SH'
#!/usr/bin/env bash
for word in "$@"; do [ "$word" = -I ] && { printf 200; exit 0; }; done
phase=$(cat "$CASE/phase")
if [ "$phase" = cold ]; then hits=$COLD_HITS; else hits=$WARM_HITS; fi
fail="" out="" format="" prev="" code=200 status=0 kind=""
for word in "$@"; do
  case "$prev" in -o|--output|-[!-]*o) out=$word ;; -w|--write-out|-[!-]*w) format=$word ;; esac
  case "$word" in --fail) fail=1 ;; --fail-with-body) fail=body ;; --*) ;; -*f*) fail=1 ;; esac
  prev=$word
done
case "${METRICS_BAD:-}" in "$phase":*|both:*) kind=${METRICS_BAD#*:} ;; esac
case "$kind" in
  refused) exit 7 ;;
  partial) status=18 ;;
  status) code=503; [ -z "$fail" ] || status=22; [ "$fail" != 1 ] || exit 22 ;;
esac
body() {
  [ "$kind" = nohits ] || printf 'fscache_cache_hits_total %s\n' "$hits"
  printf 'fscache_http_requests_total{method="GET",status="200"} 3\n'
  [ "$kind" = noput ] || printf 'fscache_http_requests_total{method="PUT",status="201"} 7\n'
}
if [ -n "$out" ]; then body >"$out"; else body; fi
[ -z "$format" ] || printf "${format//'%{http_code}'/$code}"
exit $status
SH
cat >"$work/hostbin/gradlew" <<'SH'
#!/usr/bin/env bash
echo "$PWD|$0|$*" >>"$CASE/gradle.log"
dir=.; while [ $# -gt 0 ]; do [ "$1" = -p ] && dir=$2; [ "$1" = --info ] && cold=1; shift; done
number=0; suffix=""; [ "${cold:-}" = 1 ] || suffix=$WARM_SUFFIX
for classes in $CLASS_DIRS; do mkdir -p "$dir/$classes"; echo "bytes$suffix" >"$dir/$classes/A.class"; done
if [ "${cold:-}" = 1 ]; then mode=${FAIL_COLD:-}; else mode=${FAIL_WARM:-}; fi
if [ "$mode" = block ]; then
  echo "> Task :core:compileJava"
  printf '%s\n' 'FAILURE: Build failed with an exception.' '' '* What went wrong:' \
    "Dependency verification failed for configuration ':classpath'" '' '* Try:' '> Run with --stacktrace' '' \
    'BUILD FAILED in 18s'
  exit 1
elif [ "$mode" = plain ]; then
  for number in $(seq 1 40); do echo "line $number"; done
  exit 1
fi
if [ "${cold:-}" = 1 ]; then
  echo cold >"$CASE/phase"
  while read -r task; do
    number=$((number + 1)); echo "Build cache key for task '$task' is key$number"
    if [ "$number" -le "$COLD_FC" ]; then echo "> Task $task FROM-CACHE"; else echo "> Task $task"; fi
  done <"$dir/expected-from-cache.txt"
else
  echo warm >"$CASE/phase"
  [ -z "${WARM_STDERR:-}" ] || echo "$WARM_STDERR" >&2
  while read -r task; do echo "> Task $task FROM-CACHE"; done <"$dir/expected-from-cache.txt"
fi
echo "BUILD SUCCESSFUL"
SH
chmod +x "$work/hostbin/"*


runcase() {
  local name=$1
  export COLD_HITS=$2 COLD_FC=$3 WARM_HITS=1000 WARM_SUFFIX= CLASS_DIRS=m/build/classes/java/main
  shift 3
  export CASE="$work/$name"
  local tree="$CASE/tree"
  mkdir -p "$tree/bin" "$tree/.github/policy" "$tree/bench/gradle-sample/gradle/wrapper" "$tree/bench/android-sample"
  mkdir "$CASE/scratch"
  cp "$root/bin/acceptance-gradle.sh" "$root/bin/acceptance-err-trap.sh" "$tree/bin/"
  cp "$root/.github/policy/gradle-wrapper-jar-sha256.txt" "$tree/.github/policy/"
  cp "$root/bench/gradle-sample/gradle/wrapper/gradle-wrapper.jar" "$tree/bench/gradle-sample/gradle/wrapper/"
  printf ':core:compileJava\n:module-a:compileJava\n:module-b:compileJava\n' \
    >"$tree/bench/gradle-sample/expected-from-cache.txt"
  printf ':app:compileDebugKotlin\n:lib:compileDebugKotlin\n' >"$tree/bench/android-sample/expected-from-cache.txt"
  cp "$work/hostbin/gradlew" "$tree/bench/gradle-sample/gradlew"
  : >"$CASE/gradle.log"
  echo none >"$CASE/phase"
  RC=0
  (cd "$tree" && env SCRATCH="$CASE/scratch" "$@" PATH="$work/hostbin:$PATH" \
    bash bin/acceptance-gradle.sh >"$CASE/out" 2>"$CASE/err") || RC=$?
}
call() { sed -n "$1p" "$CASE/gradle.log" | sed "s#$CASE/tree#.#; s#|[^|]*|# #"; }
wrapper_of_call() { sed -n "$1p" "$CASE/gradle.log" | cut -d'|' -f2; }
starts_with() { [[ "$1" == "$2"* ]]; }
gradle_calls() { [ "$(grep -c '' "$CASE/gradle.log")" = "$1" ]; }
err_has() { grep -q -- "$1" "$CASE/err"; }
err_has_line() { grep -qx -- "$1" "$CASE/err"; }
passed() { [ "$RC" = 0 ]; }
exited_nonzero() { [ "$RC" != 0 ]; }
rejected() { exited_nonzero && err_has '::error::'; }

cache_args="--build-cache -PcacheUrl=http://localhost:18095/ "
runcase android 0 0 SAMPLE=bench/android-sample TASK=assembleDebug
check "android: both builds ran and every check passed" passed
for number in 1 2; do
  check "android: build $number runs from the root with -p bench/android-sample assembleDebug" \
    starts_with "$(call $number)" ". -p bench/android-sample assembleDebug $cache_args"
  check "android: build $number runs bench/gradle-sample/gradlew" \
    [ "$(wrapper_of_call $number)" = bench/gradle-sample/gradlew ]
done
check "android: the expected list read is the Android sample's" \
  [ "$(cat "$CASE/scratch/actual-from-cache.txt" 2>/dev/null)" = $':app:compileDebugKotlin\n:lib:compileDebugKotlin' ]
check "scratch: the cold build log is cold.log directly in SCRATCH" [ -s "$CASE/scratch/cold.log" ]

runcase default 0 0
check "default: SAMPLE and TASK unset passes" passed
check "default: build 1 is -p bench/gradle-sample build, from the root" \
  starts_with "$(call 1)" ". -p bench/gradle-sample build $cache_args"
check "default: build 2 is -p bench/gradle-sample build, from the root" \
  starts_with "$(call 2)" ". -p bench/gradle-sample build $cache_args"
has_info() { grep -q -- --info <<<"$(call "$1")"; }
check "default: the cold build has --info" has_info 1
check "default: the warm build has no --info" not has_info 2

android=SAMPLE=bench/android-sample
runcase cold_eq 2 2 $android
check "cold check, Android sample: 2 hits for 2 FROM-CACHE lines passes" passed
runcase cold_more 3 2 $android
check "cold check, Android sample: one hit more than the FROM-CACHE lines fails with ::error::" rejected
check "cold check, Android sample: one hit more stops before the warm build" gradle_calls 1
runcase cold_less 1 2 $android
check "cold check, Android sample: one hit fewer fails with ::error::" rejected
for variant in unset SAMPLE=bench/gradle-sample; do
  settings=()
  [ "$variant" = unset ] || settings=("$variant")
  runcase "g_hit_${variant##*/}" 1 1 "${settings[@]}"
  check "cold check, Gradle sample ($variant): a hit fails with ::error:: despite a FROM-CACHE line" rejected
  check "cold check, Gradle sample ($variant): a hit stops before the warm build" gradle_calls 1
done
runcase g_zero 0 1
check "cold check, Gradle sample: zero hits passes whatever the output says" passed

runcase warm_short 2 2 $android WARM_HITS=3
check "warm check: cold hits 2, cumulative 2 + N - 1 fails with ::error::" rejected
check "warm check: the short count fails after the warm build" gradle_calls 2
runcase warm_ok 2 2 $android WARM_HITS=4
check "warm check: cold hits 2, cumulative 2 + N passes" passed

kotlin=app/build/intermediates/built_in_kotlinc/debug/compileDebugKotlin/classes
runcase bik_same 0 0 $android CLASS_DIRS=$kotlin
check "classes: identical files under built_in_kotlinc pass" passed
for classes in $kotlin app/build/intermediates/javac/debug/classes app/build/tmp/kotlin-classes/debug; do
  runcase "diff_${classes//\//_}" 0 0 $android CLASS_DIRS=$classes WARM_SUFFIX=X
  check "classes: a changed byte under ${classes#app/build/} fails with ::error::" rejected
  check "classes: the change under ${classes#app/build/} is found after the warm build" gradle_calls 2
done
runcase none 0 0 $android CLASS_DIRS=
check "classes: a sample with no class file after the cold build fails with ::error::" rejected

runcase cold_fail 0 0 FAIL_COLD=block
check "failed build: a cold build with a FAILURE: block exits non-zero" exited_nonzero
check "failed build: the cold block's heading is on stderr" err_has 'What went wrong'
check "failed build: the cold block's reason is on stderr" err_has 'Dependency verification failed'
check "failed build: a failed cold build runs no warm build" gradle_calls 1
check "failed build: the block's advice after * Try: is not printed" not err_has 'Run with --stacktrace'
check "failed build: the printed block ends at the * Try: line" not err_has 'BUILD FAILED'
runcase cold_tail 0 0 FAIL_COLD=plain
check "failed build: a cold build with no FAILURE: line exits non-zero" exited_nonzero
check "failed build: the cold build's last line is on stderr" err_has_line 'line 40'
check "failed build: the cold build's 30th line from the end is on stderr" err_has_line 'line 11'
check "failed build: nothing before the cold build's last 30 lines" not err_has_line 'line 10'
check "failed build: a failed plain cold build runs no warm build" gradle_calls 1
runcase warm_fail 0 0 FAIL_WARM=block
check "failed build: a warm build with a FAILURE: block exits non-zero" exited_nonzero
check "failed build: the warm block's heading is on stderr" err_has 'What went wrong'
check "failed build: the warm block's reason is on stderr" err_has 'Dependency verification failed'
check "failed build: the warm block comes from the second build" gradle_calls 2
runcase warm_tail 0 0 FAIL_WARM=plain
check "failed build: a warm build with no FAILURE: line exits non-zero" exited_nonzero
check "failed build: the warm build's last line is on stderr" err_has_line 'line 40'
check "failed build: nothing before the warm build's last 30 lines" not err_has_line 'line 10'
check "failed build: the plain warm failure comes from the second build" gradle_calls 2
runcase pass_quiet 0 0
check "failed build: a passing run exits 0" passed
check "failed build: a passing run prints no failure text" not err_has 'What went wrong'

for phase in cold warm; do
  for kind in status partial refused; do
    runcase "m_${phase}_$kind" 0 0 METRICS_BAD=$phase:$kind
    check "metrics: a failed $phase read (curl $kind) fails with ::error::" rejected
  done
done
for bad_metrics in cold:noput warm:noput both:noput cold:nohits; do
  runcase "m_${bad_metrics/:/_}" 0 0 METRICS_BAD=$bad_metrics
  check "metrics: a missing counter ($bad_metrics) fails with ::error::, never read as zero" rejected
done

for operation in load store; do
  runcase "warm_stderr_$operation" 0 0 \
    "WARM_STDERR=Could not $operation entry 0f3a9c from remote build cache: Connection refused"
  check "warm log: 'Could not $operation entry' on the warm build's stderr fails with ::error::" rejected
  check "warm log: 'Could not $operation entry' is found after the warm build" gradle_calls 2
done

cd "$root"
CASE=""
wrapper() {
  RC=0
  message=$(bash bin/check-acceptance.sh "$1" 2>&1 >/dev/null) || RC=$?
}
says_unknown() { grep -qi "unknown suite" <<<"$message"; }
wrapper android
check "check-acceptance android alone is a usage error (exit 2)" [ "$RC" = 2 ]
check "check-acceptance android is not an unknown suite" not says_unknown
wrapper nosuch
check "check-acceptance nosuch: exit 2" [ "$RC" = 2 ]
check "check-acceptance nosuch: says unknown suite" says_unknown
exit $((fails > 0))
