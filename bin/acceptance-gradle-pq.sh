#!/usr/bin/env bash
# bin/acceptance-gradle-pq.sh: the post-quantum check of the Gradle suite (REQ-TLS-002-AC7). The candidate is already listening
# on https://localhost:18097 with post-quantum key exchange only, certificate $PQ_TLS_DIR/cert.pem (bin/acceptance-serve.sh gradle pq).
# A Gradle build on the runner's Java 25 (JAVA_HOME) uses it as its remote cache; the build, /statusz and the refusal are checked.
set -euo pipefail
source "${BASH_SOURCE[0]%/*}/acceptance-err-trap.sh"
url=https://localhost:18097
store=$(mktemp -d)/trust.p12
trap 'rm -rf "$(dirname "$store")"' EXIT
# the runner's cacerts is read-only: cp would keep that mode and keytool could not save the store
install -m 600 "$JAVA_HOME/lib/security/cacerts" "$store"
"$JAVA_HOME/bin/keytool" -importcert -noprompt -alias fscache-pq -file "$PQ_TLS_DIR/cert.pem" -keystore "$store" -storepass changeit
export JAVA_TOOL_OPTIONS="-Djavax.net.ssl.trustStore=$store -Djavax.net.ssl.trustStorePassword=changeit"

build() {
  ./gradlew build --build-cache -PcacheUrl="$url/" --no-daemon --console=plain "$@" > /tmp/pq-build.log 2>&1 || {
    echo "::error::a build against the post-quantum server failed" >&2
    show_failure /tmp/pq-build.log
  }
}
(
cd bench/gradle-sample
# the gradle suite before this one left its outputs: a task that is up to date uploads nothing to this server
remove_build_dirs .
build --info
remove_build_dirs .
build
from_cache_tasks /tmp/pq-build.log > /tmp/pq-from-cache.txt
sort expected-from-cache.txt | diff -u - /tmp/pq-from-cache.txt || {
  echo "::error::the second build against the post-quantum server did not restore exactly the expected tasks FROM-CACHE" >&2
  exit 1
}
)
"$JAVA_HOME/bin/java" bin/acceptance-gradle-statusz.java "$url/statusz" | jq -e '.tls_key_exchange == "post-quantum key exchange only"' > /dev/null || {
  echo "::error::/statusz does not read post-quantum key exchange only" >&2
  exit 1
}
# s_client's own exit status says nothing here: the verdict is the server's handshake alert
refusal=$(openssl s_client -connect localhost:18097 -groups X25519 -tls1_3 -brief < /dev/null 2>&1 || true)
if ! grep -qF 'alert handshake failure' <<< "$refusal"; then
  printf '%s\n' "$refusal" >&2
  echo "::error::the post-quantum server did not refuse a client offering only X25519 with a handshake alert" >&2
  exit 1
fi
echo "REQ-TLS-002-AC7: a Java 25 build used the post-quantum server as its cache; X25519 alone was refused"
echo 'results=[{"ac":"REQ-TLS-002-AC7","result":"pass"}]' >> "$GITHUB_OUTPUT"
