#!/usr/bin/env bash
# bin/acceptance-maven.sh: the Maven remote-cache suite (REQ-MAVEN-001-AC1, AC2). The server is already listening on
# localhost:18098 with Basic Auth, and the extension version is already pinned in
# bench/maven-sample/.mvn/extensions.xml; COLD_LOOKUPS, COLD_UPLOADS and MODULES come from bin/check-acceptance.sh.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/acceptance-err-trap.sh"

write_settings() {
  write_maven_settings "$SCRATCH/settings.xml"
  sed 's/acceptance-secret/WRONG-password/' "$SCRATCH/settings.xml" > "$SCRATCH/settings-bad.xml"
}

# Scenarios 1 + 6: a real multi-module build uploads remote entries,
# authenticated via the documented settings.xml <server> conventions.
cold_build() (
cd "$SCRATCH/maven-sample"
rm -rf "$SCRATCH"/mvn-bc lib/target app/target
mvn -B -s "$SCRATCH/settings.xml" verify \
  -Dmaven.build.cache.location="$SCRATCH"/mvn-bc \
  -Dmaven.build.cache.remote.url=http://localhost:18098/maven \
  -Dmaven.build.cache.remote.save.enabled=true
)

check_cold_counters() (
curl -s -u mvn:acceptance-secret localhost:18098/metrics > "$SCRATCH"/m-cold.txt
puts=$(awk '/^fscache_http_requests_total\{method="PUT",status="201"\}/ {print $2}' "$SCRATCH"/m-cold.txt || true)
gets404=$(awk '/^fscache_http_requests_total\{method="GET",status="404"\}/ {print $2}' "$SCRATCH"/m-cold.txt || true)
echo "cold: uploads=${puts:-0} lookups-missed=${gets404:-0}"
test "${puts:-0}" -eq "$COLD_UPLOADS" || {
  echo "::error::cold uploads ${puts:-0}, expected $COLD_UPLOADS" >&2
  exit 1
}
test "${gets404:-0}" -eq "$COLD_LOOKUPS" || {
  echo "::error::cold lookups ${gets404:-0}, expected $COLD_LOOKUPS" >&2
  exit 1
}
)

record_cold_jars() (
cd "$SCRATCH/maven-sample"
sha256sum lib/target/lib-*.jar app/target/app-*.jar | tee "$SCRATCH"/cold-jars.sha256
)

# Scenario 2: local outputs AND local cache removed — the warm build
# can only be served by the remote.
clear_outputs() (
cd "$SCRATCH/maven-sample"
rm -rf "$SCRATCH"/mvn-bc lib/target app/target
)

# Scenarios 3 + 5: the clean second build restores from fscache, and
# the server's counters prove where the bytes came from.
warm_build() (
cd "$SCRATCH/maven-sample"
mvn -B -s "$SCRATCH/settings.xml" verify \
  -Dmaven.build.cache.location="$SCRATCH"/mvn-bc \
  -Dmaven.build.cache.remote.url=http://localhost:18098/maven \
  -Dmaven.build.cache.remote.save.enabled=true | tee "$SCRATCH"/warm.log
)

check_warm_restore() (
restored=$(grep -c 'Found cached build, restoring' "$SCRATCH"/warm.log || true)
echo "restored modules: ${restored}"
test "${restored}" -eq "$MODULES" || { echo "::error::${restored} modules restored, expected $MODULES" >&2; exit 1; }
curl -s -u mvn:acceptance-secret localhost:18098/metrics > "$SCRATCH"/m-warm.txt
hits=$(awk '/^fscache_cache_hits_total/ {print $2}' "$SCRATCH"/m-warm.txt)
echo "server-side cache hits: ${hits:-0}"
test "${hits:-0}" -ge "$MODULES" || {
  echo "::error::server saw ${hits:-0} hits; the restore did not come from the remote" >&2
  exit 1
}
)

# Scenario 4: restored artifacts are the same bytes the cold build
# uploaded.
check_identical_jars() (
cd "$SCRATCH/maven-sample"
sha256sum lib/target/lib-*.jar app/target/app-*.jar > "$SCRATCH"/warm-jars.sha256
diff -u "$SCRATCH"/cold-jars.sha256 "$SCRATCH"/warm-jars.sha256
echo "restored jars byte-identical"
)

# Scenario 7: wrong credentials, then no credentials. Documented
# behavior: build completes, errors logged, server 401s, nothing
# stored.
check_bad_credentials() (
cd "$SCRATCH/maven-sample"
before_puts=$(curl -s -u mvn:acceptance-secret localhost:18098/metrics |
  awk '/^fscache_http_requests_total\{method="PUT",status="201"\}/ {print $2}')

rm -rf "$SCRATCH"/mvn-bad lib/target app/target
mvn -B -s "$SCRATCH/settings-bad.xml" verify \
  -Dmaven.build.cache.location="$SCRATCH"/mvn-bad \
  -Dmaven.build.cache.remote.url=http://localhost:18098/maven \
  -Dmaven.build.cache.remote.save.enabled=true | tee "$SCRATCH"/bad.log
grep -q 'Error downloading cache item' "$SCRATCH"/bad.log \
  || { echo "::error::wrong credentials produced no logged download errors" >&2; exit 1; }
grep -qF -e 'status code: 401' -e 'HTTP Status: 401' "$SCRATCH"/bad.log \
  || { echo "::error::the server answered no 401 to the wrong credentials" >&2; exit 1; }

rm -rf "$SCRATCH"/mvn-none lib/target app/target
mvn -B verify \
  -Dmaven.build.cache.location="$SCRATCH"/mvn-none \
  -Dmaven.build.cache.remote.url=http://localhost:18098/maven \
  -Dmaven.build.cache.remote.save.enabled=true | tee "$SCRATCH"/none.log
grep -q 'Error downloading cache item' "$SCRATCH"/none.log \
  || { echo "::error::missing credentials produced no logged download errors" >&2; exit 1; }
grep -qF -e 'status code: 401' -e 'HTTP Status: 401' "$SCRATCH"/none.log \
  || { echo "::error::the server answered no 401 to the missing credentials" >&2; exit 1; }

after_puts=$(curl -s -u mvn:acceptance-secret localhost:18098/metrics |
  awk '/^fscache_http_requests_total\{method="PUT",status="201"\}/ {print $2}')
echo "stored uploads before=${before_puts} after=${after_puts}"
test "${after_puts}" -eq "${before_puts}" \
  || { echo "::error::unauthenticated runs stored entries on the server" >&2; exit 1; }
)

write_settings
cold_build
check_cold_counters
record_cold_jars
clear_outputs
warm_build
check_warm_restore
check_identical_jars
check_bad_credentials
results='[{"ac":"REQ-MAVEN-001-AC1","result":"pass"},{"ac":"REQ-MAVEN-001-AC2","result":"pass"}]'
echo "results=$results" >> "$GITHUB_OUTPUT"
