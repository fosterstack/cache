# bin/acceptance-common.sh: sourced by every bin/acceptance-*.sh after `set -euo pipefail`; a command that stops it
# with no message of its own is named in the log (set -E carries the trap into subshells). Shared pieces follow.
set -E
trap 'echo "::error::$0:$LINENO: $BASH_COMMAND" >&2' ERR

NETSHOOT=nicolaka/netshoot:v0.13@sha256:a20c2531bf35436ed3766cd6cfe89d352b050ccc4d7005ce6400adf97503da1b

write_maven_settings() {
  cat > "$1" <<'XML'
<settings>
  <servers>
    <server><id>fscache</id><username>mvn</username><password>acceptance-secret</password></server>
  </servers>
</settings>
XML
}

show_failure() {
  if grep -q '^FAILURE:' "$1"; then sed -n '/^FAILURE:/,/^\* Try:/p' "$1"; else tail -n 30 "$1"; fi >&2
  exit 1
}

remove_build_dirs() { find "$1" -name build -type d -not -path '*/.gradle/*' -exec rm -rf {} +; }

word_after() { awk -v p="$1" 'i = index($0, p) {split(substr($0, i + length(p)), w, " "); print w[1]; exit}' "$2"; }

cache_key() { word_after "Build cache key for task '$1' is " "$2"; }

from_cache_tasks() { awk '$1 == ">" && $2 == "Task" && $4 == "FROM-CACHE" {print $3}' "$1" | sort; }

counter() { awk -v name="$1" '$1 == name {print $2}' "$2"; }
