#!/usr/bin/env bash
# proves: REQ-ANDROID-001-AC1, REQ-ANDROID-001-AC2, REQ-ANDROID-001-AC5, REQ-GRADLE-001-AC1, REQ-GRADLE-001-AC2
# bin/acceptance-gradle.sh and bin/check-acceptance.sh with stand-ins: a fake gradlew (logs where and how it was called,
# prints the expected tasks' cache keys cold and FROM-CACHE lines warm), a fake curl (HEAD answers 200; /metrics reports
# the hits this case sets), and a scratch tree whose /tmp paths are redirected into it.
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
if [ "$(cat "$CASE/phase")" = cold ]; then h=$COLD_HITS; else h=1000; fi
printf 'fscache_cache_hits_total %s\nfscache_http_requests_total{method="PUT",status="201"} 7\n' "$h"
SH
cat >"$S/hostbin/gradlew" <<'SH'
#!/usr/bin/env bash
echo "$PWD|$0|$*" >>"$CASE/gradle.log"
dir=.; while [ $# -gt 0 ]; do [ "$1" = -p ] && dir=$2; [ "$1" = --info ] && cold=1; shift; done
mkdir -p "$dir/m/build/classes/java/main"; echo bytes >"$dir/m/build/classes/java/main/A.class"
i=0
if [ "${cold:-}" = 1 ]; then
  echo cold >"$CASE/phase"
  while read -r t; do
    i=$((i + 1)); echo "Build cache key for task '$t' is key$i"
    if [ "$i" -le "$COLD_FC" ]; then echo "> Task $t FROM-CACHE"; else echo "> Task $t"; fi
  done <"$dir/expected-from-cache.txt"
else
  echo warm >"$CASE/phase"
  while read -r t; do echo "> Task $t FROM-CACHE"; done <"$dir/expected-from-cache.txt"
fi
echo "BUILD SUCCESSFUL"
SH
chmod +x "$S/hostbin/"*

# runcase NAME COLD_HITS COLD_FC [VAR=VALUE...]: the suite script in a scratch tree, /tmp redirected, fake wrapper
runcase() {
  local n=$1; export COLD_HITS=$2 COLD_FC=$3; shift 3
  export CASE="$S/$n"; local t="$CASE/tree"
  mkdir -p "$t/bin" "$t/.github/policy" "$t/bench/gradle-sample/gradle/wrapper" "$t/bench/android-sample" "$CASE/tmp"
  sed "s#/tmp/#$CASE/tmp/#g" "$root/bin/acceptance-gradle.sh" >"$t/bin/acceptance-gradle.sh"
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

runcase cold_eq 2 2
[ "$RC" = 0 ] && ok "cold check: 2 hits for 2 FROM-CACHE lines in the cold build passes" ||
  bad "cold check: 2 hits for 2 FROM-CACHE lines in the cold build passes" "exit $RC: $(grep '::error::' "$S/cold_eq/err" | head -1)"
runcase cold_more 3 2
if [ "$RC" != 0 ] && grep -q '::error::' "$S/cold_more/err" && [ "$(grep -c '' "$S/cold_more/gradle.log")" = 1 ]; then
  ok "cold check: one hit more than the cold build's FROM-CACHE lines fails with ::error:: before the warm build"
else bad "cold check: one hit more fails with ::error:: before the warm build" "exit $RC"; fi
runcase cold_less 1 2
[ "$RC" != 0 ] && grep -q '::error::' "$S/cold_less/err" && ok "cold check: one hit fewer fails with ::error::" ||
  bad "cold check: one hit fewer fails with ::error::" "exit $RC"

cd "$root"
rc=0; err=$(bash bin/check-acceptance.sh android 2>&1 >/dev/null) || rc=$?
if [ "$rc" = 2 ] && ! grep -qi "unknown suite" <<<"$err"; then ok "check-acceptance android alone is a usage error (exit 2), not an unknown suite"
else bad "check-acceptance android alone is a usage error (exit 2), not an unknown suite" "exit $rc: $err"; fi
rc=0; err=$(bash bin/check-acceptance.sh nosuch 2>&1 >/dev/null) || rc=$?
[ "$rc" = 2 ] && grep -qi "unknown suite" <<<"$err" && ok "check-acceptance nosuch: unknown suite, exit 2" ||
  bad "check-acceptance nosuch: unknown suite, exit 2" "exit $rc: $err"
exit $((fails > 0))
