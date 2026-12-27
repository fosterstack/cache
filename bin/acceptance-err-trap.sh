# bin/acceptance-err-trap.sh: sourced by every bin/acceptance-*.sh script after `set -euo pipefail`: a command that stops it with no
# message of its own is named in the run's log (set -E carries the trap into functions and subshells). Shared pieces follow.
set -E
trap 'echo "::error::$0:$LINENO: $BASH_COMMAND" >&2' ERR

show_failure() {
  if grep -q '^FAILURE:' "$1"; then sed -n '/^FAILURE:/,/^\* Try:/p' "$1"; else tail -n 30 "$1"; fi >&2
  exit 1
}

remove_build_dirs() { find "$1" -name build -type d -not -path '*/.gradle/*' -exec rm -rf {} +; }

word_after() { awk -v p="$1" 'i = index($0, p) {split(substr($0, i + length(p)), w, " "); print w[1]; exit}' "$2"; }

cache_key() { word_after "Build cache key for task '$1' is " "$2"; }

from_cache_tasks() { { grep -F 'FROM-CACHE' "$1" || true; } | sed 's/^> Task //; s/ FROM-CACHE.*//' | sort; }
