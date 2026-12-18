#!/usr/bin/env bash
# bin/check-acceptance.sh SUITE --digests FILE --images DIR   (SUITE: gradle | maven | egress | k8s | android)
# Exit 0: the suite passed against the production candidate in DIR/production (an OCI layout bound to FILE).
# Exit 1: the suite failed, reported no passing assertion, or the layout is not the image FILE names.
# Exit 2: no suite, an unknown suite, a missing argument, or a missing image directory.
set -euo pipefail
usage() {
  echo "check-acceptance: $*; usage: check-acceptance.sh gradle|maven|egress|k8s|android --digests FILE --images DIR" >&2
  exit 2
}
fail() { echo "check-acceptance: $*" >&2; exit 1; }
suite=${1:-}
case "$suite" in
  gradle|maven|egress|k8s|android) shift ;;
  "") usage "no suite named" ;;
  *) usage "unknown suite: $suite" ;;
esac
digests="" images=""
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || usage "missing value for $1"
  case "$1" in
    --digests) digests=$2 ;;
    --images) images=$2 ;;
    *) usage "unknown argument: $1" ;;
  esac
  shift 2
done
[ -n "$digests" ] && [ -n "$images" ] || usage "missing argument"
[ -d "$images" ] || usage "the image directory $images does not exist"
# The suites run on Java 25, never the runner's default: ubuntu-24.04 image 20261129.29.1 lists 25.0.5+2 as JAVA_HOME_25_X64.
[ -n "${JAVA_HOME_25_X64:-}" ] || fail "the runner sets no JAVA_HOME_25_X64: the suites run on Java 25"
export JAVA_HOME="$JAVA_HOME_25_X64" PATH="$JAVA_HOME_25_X64/bin:$PATH"
tmp=$(mktemp -d)
cleanup() {
  [ ! -f "$tmp/extensions.xml" ] || cp "$tmp/extensions.xml" bench/maven-sample/.mvn/extensions.xml
  bash bin/acceptance-serve.sh gradle stop
  rm -rf "$tmp"
}
trap cleanup EXIT
# the image is the one Build recorded, bound to the digest list before anything is loaded or run (REQ-SUP-001-AC39)
python3 bin/check-bind.py --digests "$digests" --images "$images" || exit 1
d=$(jq -r '."image-production"' "$digests")
script=$suite; [ "$suite" != android ] || script=gradle   # the Android suite is the Gradle script on another sample
[ -f "bin/acceptance-$script.sh" ] || fail "the $suite suite script is not in the tree"
arch=$(uname -m); arch=${arch/x86_64/amd64}; arch=${arch/aarch64/arm64}   # the linux child this runner can run
# the engine reads a docker-save tar, not a bare OCI layout: build it from the layout Build recorded
bash bin/layout-archive.sh "$images/production" "$arch" "$tmp/production.tar" fscache:production > /dev/null ||
  fail "the production image layout could not be archived"
loaded=$(docker load -i "$tmp/production.tar")
ref=$(sed -n 's/^Loaded image: //p; s/^Loaded image ID: //p' <<< "$loaded" | tail -1)
[ -n "$ref" ] || fail "docker load named no image for the production candidate"
# serve takes the image by its ID, never by a tag (REQ-SUP-001-AC42)
ref=$(docker image inspect --format '{{.Id}}' "$ref") || fail "docker could not inspect the loaded production candidate"

fresh_output() { : > "$tmp/output"; }   # each suite script writes its results=JSON line to its own GITHUB_OUTPUT file
collect() { sed -n 's/^results=//p' "$tmp/output" >> "$tmp/results"; }
: > "$tmp/results"
case "$suite" in
  gradle)
    IMAGE_REF="$ref" bash bin/acceptance-serve.sh gradle main
    bash bin/acceptance-gradle.sh || fail "the gradle suite script failed against $d"
    IMAGE_REF="$ref" bash bin/acceptance-serve.sh gradle capped
    fresh_output; GITHUB_OUTPUT="$tmp/output" bash bin/acceptance-gradle-capped.sh ||
      fail "the gradle-capped suite script failed against $d"; collect
    export PQ_TLS_DIR="$tmp/tls"; mkdir "$PQ_TLS_DIR"
    IMAGE_REF="$ref" bash bin/acceptance-serve.sh gradle pq
    fresh_output; GITHUB_OUTPUT="$tmp/output" bash bin/acceptance-gradle-pq.sh ||
      fail "the gradle-pq suite script failed against $d"; collect ;;
  maven)
    cp bench/maven-sample/.mvn/extensions.xml "$tmp/extensions.xml"
    export COLD_LOOKUPS=2 COLD_UPLOADS=5 MODULES=2   # the Maven suite's environment
    for v in 1.2.0 1.2.3; do                         # each version starts from a clean state
      bash bin/acceptance-serve.sh maven stop
      rm -rf /tmp/mvn-* /tmp/m2-* /tmp/m-cold* /tmp/m-warm*
      rm -rf bench/maven-sample/target bench/maven-sample/lib/target bench/maven-sample/app/target
      # matches <version>1.2.0</version>, refuses <version>${x}</version>
      sed "s|<version>[0-9.]*</version>|<version>$v</version>|" "$tmp/extensions.xml" \
        > bench/maven-sample/.mvn/extensions.xml
      IMAGE_REF="$ref" bash bin/acceptance-serve.sh maven main
      fresh_output; GITHUB_OUTPUT="$tmp/output" bash bin/acceptance-maven.sh ||
        fail "the maven suite script failed against $d"; collect
      IMAGE_REF="$ref" bash bin/acceptance-serve.sh maven capped
      fresh_output; GITHUB_OUTPUT="$tmp/output" bash bin/acceptance-maven-capped.sh ||
        fail "the maven-capped suite script failed against $d"; collect
    done ;;
  egress)
    fresh_output; GITHUB_OUTPUT="$tmp/output" REF="$ref" bash bin/acceptance-egress.sh ||
      fail "the egress suite script failed against $d"; collect ;;
  k8s)
    docker tag "$ref" fscache-candidate:accept
    fresh_output; GITHUB_OUTPUT="$tmp/output" CANDIDATE_LOCAL=fscache-candidate:accept bash bin/acceptance-k8s.sh ||
      fail "the k8s suite script failed against $d"; collect ;;
  android)
    # the runner's own Android SDK (ANDROID_HOME); its script reports no results line, so its exit status is the verdict
    [ -d "${ANDROID_HOME:-}" ] || fail "ANDROID_HOME names no Android SDK on this runner"
    IMAGE_REF="$ref" bash bin/acceptance-serve.sh gradle main
    SAMPLE=bench/android-sample TASK=assembleDebug bash bin/acceptance-gradle.sh ||
      fail "the android suite script failed against $d"
    echo "check-acceptance: the android suite passed against $d"
    exit 0 ;;
esac
want=1; [ "$suite" != maven ] || want=4; [ "$suite" != gradle ] || want=2
jq -s -e --argjson n "$want" \
  'length == $n and all(.[]; type == "array" and length > 0 and all(.[]; .result == "pass"))' \
  "$tmp/results" > /dev/null 2>&1 ||
  fail "the $suite suite reported no passing assertion against $d (a suite that ran no test fails)"
echo "check-acceptance: the $suite suite passed against $d"
