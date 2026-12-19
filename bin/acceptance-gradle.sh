#!/usr/bin/env bash
# bin/acceptance-gradle.sh: the Gradle remote-cache suite (REQ-GRADLE-001-AC1..AC4). The server is already listening
# on localhost:18095. SAMPLE and TASK pick another project and task for the same wrapper and checks: the Android suite
# is SAMPLE=bench/android-sample TASK=assembleDebug (REQ-ANDROID-001).
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/acceptance-err-trap.sh"
sample=${SAMPLE:-bench/gradle-sample}
task=${TASK:-build}
# the wrapper jar is the reviewed one before anything runs it (REQ-SUP-001-AC32): the expected file is one line, for the
# jar, and the jar matches it
policy=.github/policy/gradle-wrapper-jar-sha256.txt
jar=bench/gradle-sample/gradle/wrapper/gradle-wrapper.jar
if [ "$(grep -c '' "$policy")" != 1 ] || [ "$(sed 's/^[0-9a-f]*//' "$policy")" != "  $jar" ] ||
  ! sha256sum -c --status "$policy"; then
  echo "acceptance-gradle: gradle-wrapper.jar does not match $policy" >&2
  exit 1
fi

# a failed build prints Gradle's own failure block (or the log's last lines), so a red run names its cause
show_failure() {
if grep -q '^FAILURE:' "$1"; then sed -n '/^FAILURE:/,/^\* Try:/p' "$1"; else tail -n 30 "$1"; fi >&2
exit 1
}

# --info makes Gradle log each task's cache key, which check_cold_keys reads
cold_build() (
bench/gradle-sample/gradlew -p "$sample" "$task" --build-cache -PcacheUrl=http://localhost:18095/ --no-daemon \
  --console=plain --info 2>&1 | tee /tmp/cold.log | { grep -E '> Task|BUILD' || true; } || show_failure /tmp/cold.log
)

# REQ-GRADLE-001-AC2 (cold half): every expected task's OWN cache
# entry is on the server — verified key by key with HEAD (which does
# not perturb the hit/miss counters) — and nothing was served from
# an empty cache. The Android sample's cold build (REQ-ANDROID-001-AC2)
# may take a task FROM-CACHE that an earlier module of the same build
# stored (its javaPreCompileDebug has the same inputs in every module):
# its hits must equal those FROM-CACHE lines.
check_cold_keys() (
: > /tmp/task-keys.txt
while read -r task; do
  key=$(awk -v t="Build cache key for task '${task}' is " 'index($0, t) {print $NF; exit}' /tmp/cold.log)
  if [ -z "${key}" ]; then
    echo "::error::no cache key logged for expected task ${task} — did it execute as cacheable?" >&2; exit 1
  fi
  echo "${task} ${key}" >> /tmp/task-keys.txt
  code=$(curl -s -o /dev/null -w '%{http_code}' -I "localhost:18095/${key}")
  [ "${code}" = "200" ] || {
    echo "::error::entry for ${task} (key ${key}) not on the server (HEAD=${code})" >&2
    exit 1
  }
  echo "stored: ${task} -> ${key}"
done < "$sample/expected-from-cache.txt"
curl -s localhost:18095/metrics > /tmp/metrics-cold.txt
hits=$(awk '/^fscache_cache_hits_total/ {print $2}' /tmp/metrics-cold.txt)
reused=0
[ "$sample" = bench/gradle-sample ] || reused=$(grep -c '^> Task .* FROM-CACHE$' /tmp/cold.log || true)
[ "${hits:-0}" -eq "$reused" ] || {
  echo "::error::cold build had ${hits:-0} hits against an empty cache; ${reused} allowed" >&2
  exit 1
}
)

# REQ-GRADLE-001-AC3: snapshot the compiled outputs so the warm
# build's restored bytes can be proven identical, not assumed.
record_cold_outputs() (
cd "$sample"
compiled_classes > /tmp/cold-classes
[ -s /tmp/cold-classes ] || { echo "::error::the cold build left no compiled class to compare" >&2; exit 1; }
xargs -0 sha256sum < /tmp/cold-classes > /tmp/cold-outputs.sha256
wc -l < /tmp/cold-outputs.sha256
)

# what javac and kotlinc wrote, sorted; built_in_kotlinc is the Android Gradle Plugin's own Kotlin compile
compiled_classes() {
find . \( -path '*/build/classes/*' -o -path '*/build/intermediates/javac/*' -o -path '*/build/tmp/kotlin-classes/*' \
  -o -path '*/build/intermediates/built_in_kotlinc/*' \) -type f -print0 | sort -z
}

clear_build_dirs() (
cd "$sample"
find . -name build -type d -not -path '*/.gradle/*' -exec rm -rf {} +
)

warm_build() (
bench/gradle-sample/gradlew -p "$sample" "$task" --build-cache -PcacheUrl=http://localhost:18095/ --no-daemon \
  --console=plain | tee /tmp/gradle-second-build.log || show_failure /tmp/gradle-second-build.log
)

# REQ-GRADLE-001-AC1: the EXACT expected task list restored FROM-CACHE
# — not "at least one". An unexpected miss in this list fails; a task
# appearing that is not in the list fails too, because it means the
# sample changed and the expectation file must change with it.
check_from_cache_list() (
grep 'FROM-CACHE' /tmp/gradle-second-build.log \
  | sed 's/^> Task //; s/ FROM-CACHE.*//' | sort > /tmp/actual-from-cache.txt
sort "$sample/expected-from-cache.txt" > /tmp/expected-from-cache.txt
echo "expected:"; cat /tmp/expected-from-cache.txt
echo "actual:"; cat /tmp/actual-from-cache.txt
if ! diff -u /tmp/expected-from-cache.txt /tmp/actual-from-cache.txt; then
  echo "::error::FROM-CACHE task list differs from $sample/expected-from-cache.txt — an unexpected miss" \
    "or an unlisted task. If the sample changed, change the expectation file in the same PR." >&2
  exit 1
fi
)

# REQ-GRADLE-001-AC2 (warm half): the restores happened ON THE
# SERVER — at least one hit per expected task (script-compilation
# entries also hit, so >= not ==), and the warm build uploaded
# NOTHING new (restored outputs must not re-upload).
check_warm_server_counters() (
expected=$(wc -l < "$sample/expected-from-cache.txt" | tr -d ' ')
cold_puts=$(awk '/^fscache_http_requests_total\{method="PUT",status="201"\}/ {print $2}' /tmp/metrics-cold.txt)
cold_hits=$(awk '/^fscache_cache_hits_total/ {print $2}' /tmp/metrics-cold.txt)
curl -s localhost:18095/metrics > /tmp/metrics-warm.txt
# the counter is cumulative: the warm build's own hits are what it added
hits=$(( $(awk '/^fscache_cache_hits_total/ {print $2}' /tmp/metrics-warm.txt) - ${cold_hits:-0} ))
warm_puts=$(awk '/^fscache_http_requests_total\{method="PUT",status="201"\}/ {print $2}' /tmp/metrics-warm.txt)
echo "warm: hits=${hits:-0} (>= ${expected} required);" \
  "PUTs cold=${cold_puts:-0} warm-cumulative=${warm_puts:-0} (must be equal)"
[ "${hits:-0}" -ge "${expected}" ] || {
  echo "::error::server saw ${hits:-0} hits, expected at least ${expected}" >&2
  exit 1
}
[ "${warm_puts:-0}" -eq "${cold_puts:-0}" ] || {
  echo "::error::the warm build uploaded new entries - restored outputs must not re-upload" >&2
  exit 1
}
)

# REQ-GRADLE-001-AC3: restored outputs are byte-identical to what the
# cold build produced.
check_identical_outputs() (
cd "$sample"
compiled_classes | xargs -0 sha256sum > /tmp/warm-outputs.sha256
if ! diff -u /tmp/cold-outputs.sha256 /tmp/warm-outputs.sha256; then
  echo "::error::restored outputs differ from the cold build's — the cache returned different bytes" >&2
  exit 1
fi
echo "outputs byte-identical across cold and restored builds"
)

# REQ-GRADLE-001-AC4: a remote-cache error Gradle shrugged off is a
# failure here. Silent degradation is the failure mode this whole
# workflow exists to catch.
check_no_ignored_errors() (
if grep -Ei 'Could not (load|store) entry|remote build cache.*(error|unavailable|disabled)' \
  /tmp/gradle-second-build.log; then
  echo "::error::the warm build logged remote-cache errors that Gradle treated as non-fatal" >&2
  exit 1
fi
echo "no ignored remote-cache errors in the warm build log"
)

cold_build
check_cold_keys
record_cold_outputs
clear_build_dirs
warm_build
check_from_cache_list
check_warm_server_counters
check_identical_outputs
check_no_ignored_errors
