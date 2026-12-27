#!/usr/bin/env bash
# proves: REQ-PROMOTE-001-AC10, REQ-TLS-002-AC7
# bin/check-acceptance.sh with stand-ins in a scratch tree: fake docker, python3 (check-bind), layout-archive, serve and
# suite scripts that log their JAVA_HOME, first PATH entry, SCRATCH, arguments and order into one calls file.
# Rules: the suites run on the Java named by JAVA_HOME_25_X64 (exit 1 naming it, before docker, when unset or empty;
# usage errors stay exit 2 and come first); the gradle suite also starts the pq server and runs the pq script, and
# needs exactly two result lines; the android suite starts no pq server. The image ID is the inspect's answer, every
# run has its own SCRATCH that is gone at exit, and the maven suite runs each extension version on its own copy.
set -euo pipefail
root=${ACC_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
work=$(mktemp -d -t cache5-javatest.XXXXXX)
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
ID=sha256:$(printf 'a%.0s' $(seq 1 64))
export TRACKED="$root/bench/maven-sample/.mvn/extensions.xml"
mkdir -p "$work/hostbin"
cat >"$work/hostbin/docker" <<'SH'
#!/usr/bin/env bash
echo "docker $*" >>"$CASE/docker.log"
case "$1" in
  load) [ -z "${FAIL_LOAD:-}" ] || exit 1; echo "${LOAD_SAYS-Loaded image: decoy:latest}" ;;
  image) [ -z "${FAIL_INSPECT:-}" ] || exit 1; echo "$FAKE_ID" ;;
esac
SH
cat >"$work/hostbin/python3" <<'SH'
#!/usr/bin/env bash
echo "python3 $*" >>"$CASE/docker.log"
SH
cat >"$work/hostbin/rm" <<'SH'
#!/usr/bin/env bash
for word in "$@"; do
  case "$word" in
    /tmp/mvn-*|/tmp/m2-*|/tmp/m-cold*|/tmp/m-warm*) echo "$word" >>"$CASE/shared-removals"; exit 0 ;;
  esac
done
exec /bin/rm "$@"
SH
printf '%s\n' '#!/usr/bin/env bash' '[ "$*" = --print-architecture ] || exit 2' 'echo "${FAKE_ARCH:-amd64}"' \
  >"$work/hostbin/dpkg"
printf '%s\n' '#!/usr/bin/env bash' 'echo "path-java"' >"$work/hostbin/java"
chmod +x "$work/hostbin/"*

stub() {
  cat >"$tree/bin/$1" <<SH
#!/usr/bin/env bash
line="$1 \$* JAVA_HOME=\${JAVA_HOME:-} PATH1=\${PATH%%:*} IMAGE_REF=\${IMAGE_REF:-}"
line+=" SCRATCH=\${SCRATCH:-} SCRATCH_IS=\$([ -d "\${SCRATCH:-}" ] && echo dir || echo none)"
echo "\$line PQ_TLS_DIR=\${PQ_TLS_DIR:-}" >>"\$CASE/calls"
$2
SH
  chmod +x "$tree/bin/$1"
}
result() { echo "echo 'results=[{\"ac\":\"$1\",\"result\":\"pass\"}]' >>\"\$GITHUB_OUTPUT\""; }
maven_log() {
  cat <<SH
own=\${SCRATCH:-/nonexistent}
version=\$(grep -o '<version>[^<]*' "\$own/maven-sample/.mvn/extensions.xml" 2>/dev/null | cut -d'>' -f2)
used=\$([ -e "\$own/$1.used" ] && echo used || echo fresh)
tracked=\$(cmp -s bench/maven-sample/.mvn/extensions.xml "\$TRACKED" && echo same || echo changed)
pom=\$([ -f "\$own/maven-sample/pom.xml" ] && echo pom || echo nopom)
echo "$1 \${version:-none} \$used \$tracked \$pom \$own" >>"\$CASE/maven.log"
touch "\$own/$1.used" 2>/dev/null
[ -z "\${MAVEN_FAIL:-}" ] || exit 1
SH
}

runcase() {
  local name=$1
  shift
  export CASE="$work/$name" FAKE_ID=$ID
  tree="$CASE/tree"
  mkdir -p "$tree/bin" "$tree/bench" "$CASE/tmp" "$CASE/imgs" "$CASE/android"
  : >"$CASE/calls"
  : >"$CASE/docker.log"
  : >"$CASE/maven.log"
  cp "$root/bin/check-acceptance.sh" "$tree/bin/"
  cp -r "$root/bench/maven-sample" "$tree/bench/"
  echo "{\"image-production\":\"$ID\"}" >"$CASE/digests.json"
  stub layout-archive.sh ': > "$3"'
  stub acceptance-serve.sh ''
  stub acceptance-gradle.sh ''
  stub acceptance-gradle-capped.sh "$(result REQ-EVICT-002-AC3)"
  stub acceptance-gradle-pq.sh '
echo "pq-output-bytes=$(wc -c <"$GITHUB_OUTPUT") dir=$([ -d "${PQ_TLS_DIR:-}" ] && echo yes || echo no)" >>"$CASE/calls"
[ -z "${PQ_FAIL:-}" ] || exit 1
[ -n "${PQ_NORESULT:-}" ] ||
  echo "results=[{\"ac\":\"REQ-TLS-002-AC7\",\"result\":\"${PQ_RESULT:-pass}\"}]" >>"$GITHUB_OUTPUT"'
  stub acceptance-maven.sh "$(maven_log maven; result REQ-MAVEN-001-AC1)"
  stub acceptance-maven-capped.sh "$(maven_log capped; result REQ-EVICT-002-AC4)"
  stub acceptance-egress.sh "$(result X)"
  stub acceptance-k8s.sh "$(result X)"
  RC=0
  (cd "$tree" && env TMPDIR="$CASE/tmp" ANDROID_HOME="$CASE/android" PATH="$work/hostbin:$PATH" \
    bash bin/check-acceptance.sh "$@" >"$CASE/out" 2>"$CASE/err") || RC=$?
}
suite_case() { runcase "$1" "$2" --digests "$work/$1/digests.json" --images "$work/$1/imgs"; }

SUITES="^acceptance-(gradle|gradle-capped|gradle-pq|maven|maven-capped|egress|k8s)\\.sh "
passed() { [ "$RC" = 0 ]; }
exited() { [ "$RC" = "$1" ]; }
err_has() { grep -qi -- "$1" "$CASE/err"; }
suite_lines() { grep -E "$SUITES" "$CASE/calls" || true; }
ran_no_suite() { [ -z "$(suite_lines)" ]; }
all_suites_have() { [ -n "$(suite_lines)" ] && ! suite_lines | grep -vqF -- "$1"; }
tmp_is_empty() { [ -z "$(ls -A "$CASE/tmp")" ]; }
scratches() { suite_lines | grep -o ' SCRATCH=[^ ]*' | cut -d= -f2 | sort -u; }
one_scratch_in_tmp() { [ -n "$(scratches)" ] && [ "$(dirname "$(scratches)")" = "$CASE/tmp" ]; }

java25=$work/j25 java21=$work/j21 java_other=$work/jother

for suite in gradle android egress; do
  export JAVA_HOME_25_X64=$java25 JAVA_HOME_21_X64=$java21 JAVA_HOME=$java_other
  suite_case "j25_$suite" $suite
  check "$suite: the run with Java 25 named exits 0" passed
  check "$suite: every suite script runs with JAVA_HOME=JAVA_HOME_25_X64 and its bin first on PATH" \
    all_suites_have " JAVA_HOME=$java25 PATH1=$java25/bin "
done
export JAVA_HOME_25_X64=$java25
unset JAVA_HOME_21_X64 JAVA_HOME
suite_case j25_only gradle
check "gradle: with JAVA_HOME and JAVA_HOME_21_X64 unset the suite passes" passed
check "gradle: with JAVA_HOME and JAVA_HOME_21_X64 unset Java 25 is still used" \
  grep -q "^acceptance-gradle.sh .*JAVA_HOME=$java25 " "$CASE/calls"

for mode in unset empty only21; do
  unset JAVA_HOME_25_X64 JAVA_HOME_21_X64
  export JAVA_HOME=$java_other
  [ "$mode" != empty ] || export JAVA_HOME_25_X64=
  [ "$mode" != only21 ] || export JAVA_HOME_21_X64=$java21
  suite_case "no25_$mode" gradle
  check "JAVA_HOME_25_X64 $mode: exit 1" exited 1
  check "JAVA_HOME_25_X64 $mode: the message names JAVA_HOME_25_X64" err_has JAVA_HOME_25_X64
  check "JAVA_HOME_25_X64 $mode: docker is never called" [ ! -s "$CASE/docker.log" ]
  check "JAVA_HOME_25_X64 $mode: no suite script runs" ran_no_suite
done

unset JAVA_HOME_25_X64 JAVA_HOME_21_X64 JAVA_HOME
check_usage() {
  local label=$1 wanted=$2
  shift 2
  runcase "usage_$label" "$@"
  check "usage error ($label) with Java 25 unset: exit 2" exited 2
  [ -z "$wanted" ] || check "usage error ($label): says $wanted" err_has "$wanted"
  check "usage error ($label): not the Java message" not err_has JAVA_HOME_25_X64
}
check_usage nosuite ""
check_usage unknown "unknown suite" nosuch --digests x --images y
check_usage noargs "" gradle
check_usage nodigests "" gradle --images "$work"
check_usage noimages "" gradle --digests x --images "$work/does-not-exist"

export JAVA_HOME_25_X64=$java25
suite_case pq_ok gradle
started=$(grep -E '^acceptance-' "$CASE/calls" | grep -v 'gradle stop' | sed 's/ JAVA_HOME=.*//' | tr '\n' ',')
expected="acceptance-serve.sh gradle main,acceptance-gradle.sh ,acceptance-serve.sh gradle capped,"
expected+="acceptance-gradle-capped.sh ,acceptance-serve.sh gradle pq,acceptance-gradle-pq.sh ,"
check "gradle: the run exits 0" passed
check "gradle: serve main, suite, serve capped, capped, serve pq, pq script, in that order" [ "$started" = "$expected" ]
check "gradle pq: the server is started with IMAGE_REF=<the image id>" \
  grep -q "^acceptance-serve.sh gradle pq .*IMAGE_REF=$ID " "$CASE/calls"
tls_dir_of() { sed -n "s/^$1 .*PQ_TLS_DIR=//p" "$CASE/calls" | head -1; }
server_dir=$(tls_dir_of 'acceptance-serve.sh gradle pq')
check "gradle pq: PQ_TLS_DIR is inside the wrapper's own temp directory" \
  [ "${server_dir#"$CASE/tmp/"}" != "$server_dir" ]
check "gradle pq: the server and the script get the same PQ_TLS_DIR" \
  [ "$(tls_dir_of acceptance-gradle-pq.sh)" = "$server_dir" ]
check "gradle pq: the directory exists when the pq script starts" grep -q 'dir=yes' "$CASE/calls"
check "gradle pq: GITHUB_OUTPUT is a fresh, empty file when the pq script starts" \
  grep -q 'pq-output-bytes=0 ' "$CASE/calls"

PQ_NORESULT=1 suite_case pq_noresult gradle
check "gradle: a pq script that reports no result line fails the suite" exited 1
check "gradle: the pq script did run before that failure" grep -q 'pq-output' "$CASE/calls"
PQ_RESULT=fail suite_case pq_failresult gradle
check "gradle: a pq result line that is not a pass fails the suite" exited 1
PQ_FAIL=1 suite_case pq_fail gradle
check "gradle: a failing pq script fails the suite" exited 1
check "gradle: the failure message names the gradle-pq script" err_has gradle-pq
check "scratch: a failed gradle run leaves nothing in TMPDIR" tmp_is_empty
suite_case pq_android android
check "android: the run exits 0" passed
check "android: starts no pq server" not grep -q 'gradle pq' "$CASE/calls"
check "android: runs no pq script" not grep -q '^acceptance-gradle-pq.sh' "$CASE/calls"
for arch in amd64 arm64; do
  FAKE_ARCH=$arch suite_case "arch_$arch" gradle
  check "archive ($arch): the run exits 0" passed
  check "the image is archived for the architecture dpkg --print-architecture names ($arch)" \
    grep -q "^layout-archive.sh [^ ]*/imgs/production $arch " "$CASE/calls"
done

inspect_line="docker image inspect --format {{.Id}} fscache:production"
for said in decoy silent; do
  if [ "$said" = silent ]; then export LOAD_SAYS=; else unset LOAD_SAYS; fi
  suite_case "id_$said" gradle
  check "image id (load says $said): the run exits 0" passed
  check "image id (load says $said): inspected by the name fscache:production" grep -qxF "$inspect_line" \
    "$CASE/docker.log"
  check "image id (load says $said): the server gets the inspected ID" \
    grep -q "^acceptance-serve.sh gradle main .*IMAGE_REF=$ID " "$CASE/calls"
done
unset LOAD_SAYS
for broken in FAIL_LOAD FAIL_INSPECT; do
  export $broken=1
  suite_case "$broken" gradle
  check "$broken: exit 1" exited 1
  check "$broken: no suite script runs" ran_no_suite
  unset $broken
done

for suite in gradle egress k8s android; do
  suite_case "scratch_$suite" $suite
  check "scratch ($suite): the run exits 0" passed
  check "scratch ($suite): one directory, made in TMPDIR, is SCRATCH for every suite script" one_scratch_in_tmp
  check "scratch ($suite): SCRATCH exists while a suite script runs" all_suites_have ' SCRATCH_IS=dir '
  check "scratch ($suite): nothing is left in TMPDIR at exit" tmp_is_empty
done

check "maven: the tracked extensions.xml names extension version 1.2.3" grep -qF '<version>1.2.3</version>' "$TRACKED"
suite_case maven_ok maven
log=$CASE/maven.log
column() { cut -d' ' -f"$1" "$log" | tr '\n' ' '; }
version_dirs() { cut -d' ' -f6 "$log" | sort -u; }
in_run_dir() {
  local dir
  for dir in $(version_dirs); do
    [[ "$dir" == "$CASE/tmp/"*/* ]] || return 1
  done
}
check "maven: the run exits 0" passed
check "maven: both scripts run for 1.2.0, then for 1.2.3, each on a copy naming that version" \
  [ "$(column 1,2)" = "maven 1.2.0 capped 1.2.0 maven 1.2.3 capped 1.2.3 " ]
check "maven: each version's directory is fresh" [ "$(column 3)" = "fresh fresh fresh fresh " ]
check "maven: the tracked bench/maven-sample is unchanged while the suites run" \
  [ "$(column 4)" = "same same same same " ]
check "maven: each copy is the whole sample" [ "$(column 5)" = "pom pom pom pom " ]
check "maven: two versions have two SCRATCH directories" [ "$(version_dirs | grep -c .)" = 2 ]
check "maven: each version's SCRATCH is inside the run's directory" in_run_dir
check "maven: the tracked bench/maven-sample is unchanged afterwards" \
  diff -r "$root/bench/maven-sample" "$tree/bench/maven-sample"
check "maven: no file under /tmp is removed by a glob" [ ! -e "$CASE/shared-removals" ]
check "scratch (maven): nothing is left in TMPDIR at exit" tmp_is_empty
MAVEN_FAIL=1 suite_case maven_fail maven
check "maven: a failing suite script fails the run" exited 1
check "scratch (maven): a failed run leaves nothing in TMPDIR" tmp_is_empty
check "maven: a failed run leaves the tracked bench/maven-sample unchanged" \
  diff -r "$root/bench/maven-sample" "$tree/bench/maven-sample"
exit $((fails > 0))
