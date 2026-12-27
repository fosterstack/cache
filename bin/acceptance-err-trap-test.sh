#!/usr/bin/env bash
# The error trap the acceptance scripts share: every script loads the same file, errtrace on,
# a failing command with no message of its own is named on stderr (::error::, script, line, command), a handled
# failure is not. No suite script names a fixed /tmp path: scratch files go under $SCRATCH.
set -euo pipefail
root=${ACC_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
work=$(mktemp -d -t cache5-trapt.XXXXXX)
trap '[ -d "$work" ] && rm -rf -- "$work"' EXIT
fails=0
check() {
  local description=$1
  shift
  if "$@"; then echo "ok: $description"; return; fi
  echo "FAIL: $description"
  fails=$((fails + 1))
  [ ! -f "$work/$case_name.err" ] || tail -n 3 "$work/$case_name.err"
}
not() { ! "$@"; }
shared=acceptance-err-trap.sh
case_name=none
source_line="source \"\${BASH_SOURCE[0]%/*}/$shared\""

names_tmp() { grep -v '^ *#' "$1" | grep -qE "(^|[ \"'>=(])/tmp[/:]"; }
for name in gradle gradle-capped gradle-pq maven maven-capped egress k8s serve; do
  script=bin/acceptance-$name.sh
  check "$script sources bin/$shared" grep -qxF "$source_line" "$root/$script"
  [ "$name" = serve ] || check "$script names no fixed /tmp path" not names_tmp "$root/$script"
done

write_case() {
  case_name=$1
  shift
  printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail' "source \"$root/bin/$shared\"" "$@" >"$work/$case_name.sh"
  RC=0
  bash "$work/$case_name.sh" >"$work/$case_name.out" 2>"$work/$case_name.err" </dev/null || RC=$?
}
line_of() { grep -n "$1" "$work/$case_name.sh" | cut -d: -f1; }
names_failure() {
  local line=$1 command=$2
  grep '^::error::' "$work/$case_name.err" | grep -F "$work/$case_name.sh" |
    grep -E "(^|[^0-9])$line([^0-9]|\$)" | grep -qF "$command"
}

write_case sub 'f() {' '  ( false )' '}' 'f'
line=$(line_of '( false )')
check "a failing command in a subshell inside a function exits non-zero" [ "$RC" != 0 ]
check "that failure prints ::error:: with the script path, line $line and 'false'" names_failure "$line" false

write_case top 'echo before' 'false' 'echo after'
line=$(line_of '^false$')
check "a failing command at the top level exits non-zero" [ "$RC" != 0 ]
check "a failing command at the top level prints its ::error:: line" names_failure "$line" false
check "a failing command at the top level still stops the script" not grep -q after "$work/top.out"

write_case handled 'false || echo or-list' 'if false; then echo no; else echo if-else; fi' 'f() { false; }' \
  'f || echo func-or' 'while false; do :; done' 'x=$(false || echo sub-or)' '! false' 'echo done'
check "handled failures (||, if, while, !, a substitution's ||) exit 0" [ "$RC" = 0 ]
check "a script with handled failures runs to its end" grep -qx done "$work/handled.out"
check "handled failures print no ::error:: line" not grep -q '::error::' "$work/handled.err"

write_case clean 'true' 'echo fine'
check "a script that succeeds exits 0" [ "$RC" = 0 ]
check "a script that succeeds prints nothing on stderr" [ ! -s "$work/clean.err" ]
exit $((fails > 0))
