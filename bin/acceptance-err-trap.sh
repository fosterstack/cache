# bin/acceptance-err-trap.sh: sourced by every bin/acceptance-*.sh script after `set -euo pipefail`, so a command that stops the
# script under errexit with no message of its own is named in the run's log (set -E carries the trap into functions and subshells).
set -E
trap 'echo "::error::$0:$LINENO: $BASH_COMMAND" >&2' ERR
