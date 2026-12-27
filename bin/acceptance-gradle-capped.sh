#!/usr/bin/env bash
# bin/acceptance-gradle-capped.sh: the Gradle capped-server suite (REQ-EVICT-002-AC3). The capped server is already
# listening on localhost:18096. Its last step writes the AC it asserted to $GITHUB_OUTPUT for bin/check-acceptance.sh.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/acceptance-err-trap.sh"
capped_build() {
  ./gradlew build --build-cache -PcacheUrl=http://localhost:18096/ --no-daemon --console=plain --info 2>&1
}

write_oversized_java() { # target-file, package
  mkdir -p "$(dirname "$1")"
  {
    echo "package $2;"
    echo "public final class BenchBlob {"
    echo "  private BenchBlob() {}"
    for i in 1 2 3 4; do
      printf '  public static final String D%d = "%s";\n' "$i" \
        "$(head -c 18000 /dev/urandom | base64 | tr -d '\n')"
    done
    echo "}"
  } > "$1"
}

head_code() { curl -s -o /dev/null -w '%{http_code}' -I "localhost:18096/$1"; }

cold_build() (
  bigsrc="$SCRATCH"/BenchBlob.java
  write_oversized_java "$bigsrc" com.fosterstack.bench.a
  # a = cold, b = warm — both carry the oversized module-a output.
  for copy in a b; do
    cp -r bench/gradle-sample "$SCRATCH/gradle-capped-${copy}"
    remove_build_dirs "$SCRATCH/gradle-capped-${copy}"
    cp "$bigsrc" "$SCRATCH/gradle-capped-${copy}/module-a/src/main/java/com/fosterstack/bench/a/BenchBlob.java"
  done
  cp -r bench/gradle-sample "$SCRATCH"/gradle-recovery
  remove_build_dirs "$SCRATCH"/gradle-recovery
  (cd "$SCRATCH"/gradle-capped-a && capped_build | tee "$SCRATCH"/capped-cold.log) \
    || {
      echo "::error::first (cold) build against the capped server failed" \
        "- a 413 must be a cache miss, never a build failure" >&2
      exit 1
    }
)

# a small task that finished before the 413 uploaded and is on the server
check_stored_key() (
  core_key=$(cache_key ':core:compileJava' "$SCRATCH"/capped-cold.log)
  [ -n "${core_key}" ] || {
    echo "::error::no cache key logged for :core:compileJava in the cold build" >&2
    exit 1
  }
  code=$(head_code "${core_key}")
  [ "${code}" = "200" ] || {
    echo "::error:::core:compileJava (key ${core_key}), uploaded before the 413, must be on the server:" \
      "HEAD=${code}" >&2
    exit 1
  }
  echo "before 413, stored: :core:compileJava -> ${core_key} (HEAD 200)"
)

# the oversized task's own key is the one the 413 line names, and it is not stored
check_rejected_key() (
  a_key=$(cache_key ':module-a:compileJava' "$SCRATCH"/capped-cold.log)
  [ -n "${a_key}" ] || {
    echo "::error::no cache key logged for the oversized task :module-a:compileJava" >&2
    exit 1
  }
  rej_key=$(word_after "Could not store entry " "$SCRATCH"/capped-cold.log)
  [ "${rej_key}" = "${a_key}" ] || {
    echo "::error::the 413'd entry (${rej_key:-none}) is not :module-a:compileJava's key (${a_key})" >&2
    exit 1
  }
  code=$(head_code "${a_key}")
  [ "${code}" = "404" ] || {
    echo "::error::the oversized :module-a:compileJava key ${a_key} must be absent (rejected, not stored):" \
      "HEAD=${code}" >&2
    exit 1
  }
  echo "rejected, absent: :module-a:compileJava -> ${a_key} (413, HEAD 404)"
)

# remote caching was disabled after the 413, so a cacheable task reached after the oversized one did not upload
check_post_413_tasks() (
  post_found=0
  for t in ':module-b:compileJava' ':module-c:compileJava'; do
    k=$(cache_key "$t" "$SCRATCH"/capped-cold.log)
    [ -n "${k}" ] || continue
    post_found=1
    code=$(head_code "${k}")
    [ "${code}" = "404" ] || {
      echo "::error::${t} (key ${k}) ran after the 413 but is on the server (HEAD=${code})" \
        "- remote caching should have been disabled" >&2
      exit 1
    }
    echo "after 413, absent: ${t} -> ${k} (HEAD 404)"
  done
  [ "${post_found}" -eq 1 ] || {
    echo "::error::no post-413 cacheable task key found in the cold log to verify" >&2
    exit 1
  }
)

check_cap_metrics() (
  curl -s localhost:18096/metrics > "$SCRATCH"/capped-metrics.txt
  put201=$(awk '$1 == "fscache_http_requests_total{method=\"PUT\",status=\"201\"}" {print $2}' \
    "$SCRATCH"/capped-metrics.txt)
  put413=$(awk '$1 == "fscache_http_requests_total{method=\"PUT\",status=\"413\"}" {print $2}' \
    "$SCRATCH"/capped-metrics.txt)
  echo "capped server (after cold build): 201s=${put201:-0} 413s=${put413:-0}"
  [ "${put413:-0}" -ge 1 ] || {
    echo "::error::no PUT was rejected 413 - the oversized output did not exercise the cap" >&2
    exit 1
  }
  [ "${put201:-0}" -ge 1 ] || {
    echo "::error::no PUT was stored - a small output before the 413 must still cache" >&2
    exit 1
  }
  grep -q 'remote build cache was disabled' "$SCRATCH"/capped-cold.log || {
    echo "::error::expected Gradle to disable the remote cache for the rest of the build after the 413" >&2
    exit 1
  }
)

warm_build() (
  (cd "$SCRATCH"/gradle-capped-b && capped_build | tee "$SCRATCH"/capped-warm.log) \
    || {
      echo "::error::second (warm) build against the capped server failed" >&2
      exit 1
    }
  # the restore list is exactly the small task stored before the 413; module-a re-executes and 413s again
  from_cache_tasks "$SCRATCH"/capped-warm.log > "$SCRATCH"/capped-warm-from-cache.txt
  printf ':core:compileJava\n' > "$SCRATCH"/capped-warm-expected.txt
  echo "restored FROM-CACHE:"; cat "$SCRATCH"/capped-warm-from-cache.txt
  if ! diff -u "$SCRATCH"/capped-warm-expected.txt "$SCRATCH"/capped-warm-from-cache.txt; then
    echo "::error::warm restore list is not exactly the pre-stored small task (:core:compileJava)" >&2
    exit 1
  fi
  grep -qF '> Task :module-a:compileJava' "$SCRATCH"/capped-warm.log || {
    echo "::error:::module-a:compileJava did not execute in the warm build" >&2
    exit 1
  }
  grep -qF 'executed, 1 from cache' "$SCRATCH"/capped-warm.log || {
    echo "::error::warm build summary is not '... 1 from cache' (expected exactly one restore)" >&2
    exit 1
  }
  echo "warm build: only :core:compileJava restored; :module-a executed locally"
)

recovery_build() (
  # a build of the original sample (no oversized file) against the same capped server still gets a remote hit
  (cd "$SCRATCH"/gradle-recovery && capped_build | tee "$SCRATCH"/capped-recovery.log) \
    || {
      echo "::error::the recovery build (original sample, no oversized file) failed" >&2
      exit 1
    }
  if ! grep -qxF '> Task :core:compileJava FROM-CACHE' "$SCRATCH"/capped-recovery.log; then
    echo "::error::a subsequent small-only build did NOT get a remote cache hit - the cap poisoned later builds" >&2
    exit 1
  fi
  if grep -q 'remote build cache was disabled' "$SCRATCH"/capped-recovery.log; then
    echo "::error::the recovery build disabled the remote cache - a small-only build must not 413" >&2
    exit 1
  fi
  echo "recovery: the original sample got :core:compileJava FROM-CACHE against the same capped server"
)

probe_oversized() (
  # the rejection mechanism probed directly: 413, the header, and the entry is not retrievable
  head -c 65536 /dev/zero | tr '\0' 'y' > "$SCRATCH"/oversized-probe.bin
  status=$(curl -s -D "$SCRATCH"/oversized-probe.hdr -o /dev/null -w '%{http_code}' -X PUT \
    --data-binary @"$SCRATCH"/oversized-probe.bin http://localhost:18096/oversizedprobe)
  [ "$status" = 413 ] || { echo "::error::oversized probe was not 413" >&2; exit 1; }
  grep -qiF 'X-FSCache-Reject: entry-exceeds-cache-cap' "$SCRATCH"/oversized-probe.hdr || {
    echo "::error::413 lacks the X-FSCache-Reject: entry-exceeds-cache-cap header" >&2
    exit 1
  }
  code=$(curl -s -o /dev/null -w '%{http_code}' -I http://localhost:18096/oversizedprobe)
  [ "$code" = "404" ] || {
    echo "::error::rejected entry is retrievable (${code}) - it was stored" >&2
    exit 1
  }
  echo "REQ-EVICT-002-AC3: both builds succeeded; oversized 413'd and absent; recovery confirmed"
)

cold_build
check_stored_key
check_rejected_key
check_post_413_tasks
check_cap_metrics
warm_build
recovery_build
probe_oversized
echo 'results=[{"ac":"REQ-EVICT-002-AC3","result":"pass"}]' >> "$GITHUB_OUTPUT"
