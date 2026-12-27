#!/usr/bin/env bash
# bin/acceptance-maven-capped.sh: the Maven capped-server suite (REQ-EVICT-002-AC4). The capped server is already
# listening on localhost:18099. It writes the AC it asserted to $GITHUB_OUTPUT for bin/check-acceptance.sh.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/acceptance-err-trap.sh"

# Keep the full build-cache extension log (INFO level, not -q) so the real app artifact key and its 413 rejection
# are identifiable.
run_build() { # dir, cache-location, logfile
  (cd "$1" && mvn -B -s "$SCRATCH/settings.xml" verify \
    -Dmaven.build.cache.location="$2" \
    -Dmaven.build.cache.remote.url=http://localhost:18099/maven \
    -Dmaven.build.cache.remote.save.enabled=true) 2>&1 | tee "$3"
}

# One incompressible 512 KiB resource, generated once and copied byte-for-byte into both workspaces, so the app
# module has the same cache key in a and b. 512 KiB exceeds the 256 KiB cap even after the cache's gzip; the lib
# module stays small and caches normally.
cold_and_warm_builds() (
  write_maven_settings "$SCRATCH/settings.xml"
  head -c 524288 /dev/urandom > "$SCRATCH"/mvn-oversized-shared.bin
  for copy in a b; do
    cp -r "$SCRATCH/maven-sample" "$SCRATCH/mvn-capped-${copy}"
    rm -rf "$SCRATCH/mvn-capped-${copy}/lib/target" "$SCRATCH/mvn-capped-${copy}/app/target"
    mkdir -p "$SCRATCH/mvn-capped-${copy}/app/src/main/resources"
    cp "$SCRATCH"/mvn-oversized-shared.bin \
      "$SCRATCH/mvn-capped-${copy}/app/src/main/resources/bench-large.bin"
  done
  run_build "$SCRATCH"/mvn-capped-a "$SCRATCH"/mvn-bc-capped-a "$SCRATCH"/mvn-capped-a.log \
    || {
      echo "::error::first capped build failed - an oversized output must be a cache miss, never a build failure" >&2
      exit 1
    }
  run_build "$SCRATCH"/mvn-capped-b "$SCRATCH"/mvn-bc-capped-b "$SCRATCH"/mvn-capped-b.log \
    || { echo "::error::second capped build failed - the oversized app must not break a same-key rebuild" >&2; exit 1; }
)

# the app hashed to the same key in both builds; the local cache stores a built module under
# <loc>/v1.1/<group>/app/<KEY>/local/, whatever the remote did
check_shared_key() {
  app_local_a=$(find "$SCRATCH"/mvn-bc-capped-a -type f -path '*/app/*/local/app.jar' | head -1)
  app_local_b=$(find "$SCRATCH"/mvn-bc-capped-b -type f -path '*/app/*/local/app.jar' | head -1)
  test -n "$app_local_a" && test -n "$app_local_b" \
    || { echo "::error::app module was not built into either local cache - cannot identify its key" >&2; exit 1; }
  app_key_a=$(basename "$(dirname "$(dirname "$app_local_a")")")
  app_key_b=$(basename "$(dirname "$(dirname "$app_local_b")")")
  echo "app cache key: a=${app_key_a} b=${app_key_b}"
  test "$app_key_a" = "$app_key_b" \
    || {
      echo "::error::app cache key differs across workspaces (${app_key_a} vs ${app_key_b})" \
        "- the oversized resource was not shared byte-for-byte" >&2
      exit 1
    }
  app_key="$app_key_a"
}

# the extension uploads the oversized app artifact and the server answers 413. The resolver words it differently by
# runner image (older: "status code: 413 ... Request Entity Too Large", newer: "HTTP Status: 413"); the Maven 413
# test pins both.
check_413_on_real_key() (
  grep -Fq -e 'status code: 413' -e 'HTTP Status: 413' -e 'Request Entity Too Large' "$SCRATCH"/mvn-capped-a.log \
    || { echo "::error::build a logged no 413 - the oversized app upload was not rejected by the server" >&2; exit 1; }
  grep -Fq "app/${app_key}/app.jar" "$SCRATCH"/mvn-capped-a.log \
    || { echo "::error::build a never attempted the app/${app_key}/app.jar remote save" >&2; exit 1; }
)

# a remotely restored artifact lands under fscache/, a locally built one under local/
check_remote_absence() (
  if find "$SCRATCH"/mvn-bc-capped-a "$SCRATCH"/mvn-bc-capped-b -type f -path '*/app/*/fscache/*.jar' | grep -q .; then
    echo "::error::the oversized app archive was restored from the remote despite the cap" >&2; exit 1
  fi
  app_jar=http://localhost:18099/maven/v1.1/com.fosterstack.bench/app/${app_key}/app.jar
  app_code=$(curl -s -u mvn:acceptance-secret -o /dev/null -w '%{http_code}' -I "$app_jar")
  test "$app_code" = "404" \
    || {
      echo "::error::app/${app_key}/app.jar is retrievable from the remote (${app_code})" \
        "- the oversized artifact was stored" >&2
      exit 1
    }
)

check_small_module_restore() (
  grep -q 'Found cached build, restoring com.fosterstack.bench:lib' "$SCRATCH"/mvn-capped-b.log \
    || { echo "::error::the small lib module was NOT restored from the remote on the second build" >&2; exit 1; }
  find "$SCRATCH"/mvn-bc-capped-b -type f -path '*/lib/*/fscache/lib.jar' | grep -q . \
    || { echo "::error::lib was not populated from the remote (no fscache/lib.jar) on the second build" >&2; exit 1; }
  lib_a=$(sha256sum "$SCRATCH"/mvn-capped-a/lib/target/lib-*.jar | awk '{print $1}')
  lib_b=$(sha256sum "$SCRATCH"/mvn-capped-b/lib/target/lib-*.jar | awk '{print $1}')
  echo "lib sha256: a=${lib_a} b=${lib_b}"
  test "$lib_a" = "$lib_b" \
    || { echo "::error::remotely restored lib jar differs from the uploaded bytes" >&2; exit 1; }
)

probe_oversized() (
  head -c 524288 /dev/urandom > "$SCRATCH"/mvn-oversized-probe.bin
  status=$(curl -s -u mvn:acceptance-secret -D "$SCRATCH"/mvn-oversized-probe.hdr \
    -o /dev/null -w '%{http_code}' -X PUT \
    --data-binary @"$SCRATCH"/mvn-oversized-probe.bin http://localhost:18099/maven/oversizedprobe)
  test "$status" = 413 || { echo "::error::oversized probe was not 413" >&2; exit 1; }
  grep -qiF 'X-FSCache-Reject: entry-exceeds-cache-cap' "$SCRATCH"/mvn-oversized-probe.hdr \
    || { echo "::error::413 lacks the X-FSCache-Reject: entry-exceeds-cache-cap header" >&2; exit 1; }
  code=$(curl -s -u mvn:acceptance-secret -o /dev/null -w '%{http_code}' -I http://localhost:18099/maven/oversizedprobe)
  test "$code" = "404" || { echo "::error::rejected entry is retrievable (${code}) - it was stored" >&2; exit 1; }
  echo "REQ-EVICT-002-AC4: identical app key ${app_key} across builds; oversized app upload 413'd and absent from the" \
    "remote; small lib restored remotely byte-for-byte; reject mechanism verified"
)

cold_and_warm_builds
check_shared_key
check_413_on_real_key
check_remote_absence
check_small_module_restore
probe_oversized
echo 'results=[{"ac":"REQ-EVICT-002-AC4","result":"pass"}]' >> "$GITHUB_OUTPUT"
